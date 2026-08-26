"""npm manifest parsing: ``package.json`` and ``package-lock.json``.

Parsing only. No registry queries, no ``npm install``, no script execution -- a manifest
is untrusted input and running anything from it would be a security defect, not a
convenience.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)

#: Manifest sections and what each implies about how the dependency is used.
#:
#: ``dependency_type`` is recorded rather than judged: a crypto library in
#: ``devDependencies`` is a different situation from one in ``dependencies``, and the
#: assessment layer -- not the parser -- decides whether that matters.
_DEPENDENCY_SECTIONS = {
    "dependencies": "runtime",
    "devDependencies": "development",
    "peerDependencies": "peer",
    "optionalDependencies": "optional",
    "bundledDependencies": "bundled",
    "bundleDependencies": "bundled",
}

#: Specifier prefixes that mean the version is not pinned to an exact release.
_RANGE_CHARS = ("^", "~", ">", "<", "*", "|", " ", "x", "X")


@dataclass(frozen=True)
class NpmDependency:
    """One declared dependency, exactly as the manifest states it."""

    name: str
    version_specifier: str | None
    section: str
    dependency_type: str
    is_direct: bool | None
    """``None`` when the manifest does not establish directness -- a lockfile without a
    root entry cannot distinguish a hoisted transitive from a declared dependency."""

    resolved_version: str | None = None
    """Concrete version from a lockfile, when one was read."""

    integrity: str | None = None
    """Lockfile integrity hash. Provenance metadata, not a cryptographic finding --
    it is a package checksum, not cryptography the scanned project performs."""

    @property
    def version(self) -> str | None:
        """Best available version: the resolved one if known, else the specifier.

        A specifier such as ``^9.0.2`` is not a version, so ``is_pinned`` records
        whether the value is exact rather than letting a caller assume it.
        """
        return self.resolved_version or self.version_specifier

    @property
    def is_pinned(self) -> bool:
        if self.resolved_version:
            return True
        spec = (self.version_specifier or "").strip()
        if not spec:
            return False
        return not any(c in spec for c in _RANGE_CHARS)


def parse_package_json(content: bytes, path: str) -> list[NpmDependency]:
    """Parse ``package.json``. Returns an empty list on malformed input.

    A malformed manifest is reported by the caller as a skip with a reason, never raised:
    one bad file must not discard a repository's findings.
    """
    try:
        data = json.loads(content.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.debug("package.json parse failed for %s: %s", path, exc)
        return []

    if not isinstance(data, dict):
        return []

    out: list[NpmDependency] = []
    for section, dep_type in _DEPENDENCY_SECTIONS.items():
        block = data.get(section)
        if isinstance(block, dict):
            for name, spec in block.items():
                if not isinstance(name, str):
                    continue
                out.append(
                    NpmDependency(
                        name=name,
                        version_specifier=spec if isinstance(spec, str) else None,
                        section=section,
                        dependency_type=dep_type,
                        is_direct=True,
                    )
                )
        elif isinstance(block, list):
            # bundledDependencies is an array of names with no versions.
            for name in block:
                if isinstance(name, str):
                    out.append(
                        NpmDependency(
                            name=name,
                            version_specifier=None,
                            section=section,
                            dependency_type=dep_type,
                            is_direct=True,
                        )
                    )
    return out


def parse_package_lock(content: bytes, path: str) -> list[NpmDependency]:
    """Parse ``package-lock.json``, which gives concrete versions and transitives.

    Handles lockfile v1 (``dependencies``) and v2/v3 (``packages``). v2 files contain
    both; ``packages`` is preferred because it records ``dev`` and depth explicitly.
    """
    try:
        data = json.loads(content.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.debug("package-lock.json parse failed for %s: %s", path, exc)
        return []

    if not isinstance(data, dict):
        return []

    if isinstance(data.get("packages"), dict):
        return _parse_lock_v2(data["packages"])
    if isinstance(data.get("dependencies"), dict):
        return _parse_lock_v1(data["dependencies"])
    return []


def _root_declared_names(packages: dict) -> frozenset[str]:
    """Names the root project actually declares, from the lockfile's own root entry.

    Depth alone does not establish directness: npm hoists transitive dependencies to
    ``node_modules/`` root, so ``jws`` (pulled in by ``jsonwebtoken``) sits at depth 1
    beside the packages the project really declared. Reporting it as direct would be
    wrong, and directness feeds how a reviewer prioritises a finding.

    The root entry (key ``""``) carries the project's own dependency blocks, which is
    the authoritative answer.
    """
    root = packages.get("")
    if not isinstance(root, dict):
        return frozenset()
    declared: set[str] = set()
    for section in _DEPENDENCY_SECTIONS:
        block = root.get(section)
        # A dependency block is a mapping of name -> specifier, except
        # bundledDependencies which is a bare list of names. Iterating either yields
        # the names, which is all this needs.
        if isinstance(block, dict | list):
            declared.update(k for k in block if isinstance(k, str))
    return frozenset(declared)


def _parse_lock_v2(packages: dict) -> list[NpmDependency]:
    """Lockfile v2/v3: keys are paths like ``node_modules/jsonwebtoken``.

    Directness is taken from the root entry's declared dependencies where the lockfile
    provides them, because npm hoisting makes nesting depth unreliable (see
    :func:`_root_declared_names`). When the root entry declares nothing -- some
    lockfiles omit it -- directness is not determinable and is reported as such rather
    than guessed from depth.
    """
    declared = _root_declared_names(packages)

    out: list[NpmDependency] = []
    for key, meta in packages.items():
        if not key or not isinstance(meta, dict):
            continue  # "" is the root project itself
        if "node_modules/" not in key:
            continue

        name = key.split("node_modules/")[-1]
        depth = key.count("node_modules/")
        is_dev = bool(meta.get("dev", False))

        # Nested entries are unambiguously transitive. For hoisted (depth-1) entries,
        # trust the root declaration list when we have one.
        if depth > 1:
            is_direct: bool | None = False
        elif declared:
            is_direct = name in declared
        else:
            is_direct = None

        out.append(
            NpmDependency(
                name=name,
                version_specifier=None,
                section="devDependencies" if is_dev else "dependencies",
                dependency_type="development" if is_dev else "runtime",
                is_direct=is_direct,
                resolved_version=(
                    meta.get("version") if isinstance(meta.get("version"), str) else None
                ),
                integrity=(
                    meta.get("integrity")
                    if isinstance(meta.get("integrity"), str)
                    else None
                ),
            )
        )
    return out


def _parse_lock_v1(dependencies: dict, depth: int = 1) -> list[NpmDependency]:
    """Lockfile v1: a genuinely nested tree, so depth *is* reliable here.

    v1 does not hoist in the lockfile representation, which is why this function can use
    depth where :func:`_parse_lock_v2` cannot.
    """
    out: list[NpmDependency] = []
    for name, meta in dependencies.items():
        if not isinstance(name, str) or not isinstance(meta, dict):
            continue
        is_dev = bool(meta.get("dev", False))
        out.append(
            NpmDependency(
                name=name,
                version_specifier=None,
                section="devDependencies" if is_dev else "dependencies",
                dependency_type="development" if is_dev else "runtime",
                is_direct=depth == 1,
                resolved_version=(
                    meta.get("version") if isinstance(meta.get("version"), str) else None
                ),
                integrity=(
                    meta.get("integrity")
                    if isinstance(meta.get("integrity"), str)
                    else None
                ),
            )
        )
        nested = meta.get("dependencies")
        if isinstance(nested, dict):
            out.extend(_parse_lock_v1(nested, depth + 1))
    return out
