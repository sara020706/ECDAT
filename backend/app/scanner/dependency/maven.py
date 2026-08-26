"""Maven and Gradle manifest parsing: ``pom.xml``, ``build.gradle``, ``build.gradle.kts``.

``pom.xml`` is parsed with ``defusedxml``. That is not optional hardening: a plain XML
parser on untrusted input is vulnerable to entity-expansion (billion laughs) and external
entity (XXE) attacks, and a repository under analysis is untrusted by definition.

Gradle build scripts are Groovy or Kotlin **programs**, not data. They are matched
textually for dependency declarations, at reduced confidence, because fully resolving
them would mean executing them. Executing repository build tooling is prohibited.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from defusedxml import ElementTree as DefusedET

logger = logging.getLogger(__name__)

_POM_NS = "{http://maven.apache.org/POM/4.0.0}"

#: Maven scopes and how each is used. Recorded, not judged.
_SCOPE_TYPES = {
    "compile": "runtime",
    "provided": "provided",
    "runtime": "runtime",
    "test": "test",
    "system": "system",
    "import": "import",
}

#: Gradle configuration names, mapped to the same vocabulary.
_GRADLE_CONFIGS = {
    "implementation": "runtime",
    "api": "runtime",
    "compileOnly": "provided",
    "compileOnlyApi": "provided",
    "runtimeOnly": "runtime",
    "testImplementation": "test",
    "testCompileOnly": "test",
    "testRuntimeOnly": "test",
    "annotationProcessor": "provided",
    "compile": "runtime",
    "testCompile": "test",
}

#: `implementation 'group:artifact:version'` / `implementation("g:a:v")`
#: Not anchored to line start: `dependencies { implementation 'g:a:v' }` is a valid
#: one-liner. Comments are stripped before matching, so an unanchored pattern still
#: cannot match a commented-out declaration.
_GRADLE_STRING_DEP = re.compile(
    r"(?:^|[{;\s])(?P<config>[A-Za-z][A-Za-z0-9]*)\s*[( ]\s*"
    r"['\"](?P<coord>[A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+(?::[^'\"]*)?)['\"]"
)

#: `implementation group: 'g', name: 'a', version: 'v'`
_GRADLE_MAP_DEP = re.compile(
    r"(?:^|[{;\s])(?P<config>[A-Za-z][A-Za-z0-9]*)\s+"
    r"group\s*:\s*['\"](?P<group>[^'\"]+)['\"]\s*,\s*"
    r"name\s*:\s*['\"](?P<name>[^'\"]+)['\"]"
    r"(?:\s*,\s*version\s*:\s*['\"](?P<version>[^'\"]+)['\"])?"
)


@dataclass(frozen=True)
class MavenDependency:
    """One declared JVM dependency."""

    group_id: str | None
    artifact_id: str
    version: str | None
    scope: str
    dependency_type: str
    is_direct: bool
    manifest_section: str
    optional: bool = False

    @property
    def coordinate(self) -> str:
        """``groupId:artifactId``, the conventional identifier."""
        return f"{self.group_id}:{self.artifact_id}" if self.group_id else self.artifact_id

    @property
    def name(self) -> str:
        """Name used for KB lookup. The artifactId is what library entries key on."""
        return self.artifact_id

    @property
    def is_pinned(self) -> bool:
        """A Maven version is pinned unless it is a range, a property or a snapshot.

        ``${some.version}`` is a property reference that this parser resolves where the
        properties block allows, and otherwise reports as unresolved rather than pinned.
        """
        v = (self.version or "").strip()
        if not v:
            return False
        # `${maven.property}`, Gradle's `$gradleVar`, a version range, or a snapshot --
        # none of these is a concrete release, so none is pinned.
        return not (
            v.startswith(("$", "[", "(")) or v.endswith("SNAPSHOT")
        )


def parse_pom(content: bytes, path: str) -> list[MavenDependency]:
    """Parse ``pom.xml`` with defusedxml.

    Handles ``<dependencies>``, ``<dependencyManagement>`` and simple ``${property}``
    version substitution from the ``<properties>`` block. Parent-POM inheritance and
    transitive resolution are **not** performed -- both require fetching other POMs, and
    a scanner does not make network requests.
    """
    try:
        root = DefusedET.fromstring(content)
    except Exception as exc:
        logger.debug("pom.xml parse failed for %s: %s", path, exc)
        return []

    properties = _pom_properties(root)
    out: list[MavenDependency] = []

    # Direct dependencies.
    for section, is_direct in (("dependencies", True), ("dependencyManagement", False)):
        for container in root.iter():
            if not container.tag.endswith(section):
                continue
            for dep in container.iter():
                if not dep.tag.endswith("dependency"):
                    continue
                parsed = _pom_dependency(dep, properties, section, is_direct)
                if parsed is not None:
                    out.append(parsed)

    # A dependency can appear in both blocks; keep the direct declaration.
    seen: dict[tuple[str | None, str], MavenDependency] = {}
    for dep in out:
        key = (dep.group_id, dep.artifact_id)
        existing = seen.get(key)
        if existing is None or (dep.is_direct and not existing.is_direct):
            seen[key] = dep
    return list(seen.values())


def _pom_properties(root) -> dict[str, str]:
    props: dict[str, str] = {}
    for element in root.iter():
        if not element.tag.endswith("properties"):
            continue
        for child in element:
            tag = child.tag.replace(_POM_NS, "")
            if child.text:
                props[tag] = child.text.strip()
    return props


def _pom_dependency(
    dep, properties: dict[str, str], section: str, is_direct: bool
) -> MavenDependency | None:
    def text(tag: str) -> str | None:
        for child in dep:
            if child.tag.replace(_POM_NS, "") == tag:
                return (child.text or "").strip() or None
        return None

    artifact = text("artifactId")
    if not artifact:
        return None

    version = text("version")
    if version and version.startswith("${") and version.endswith("}"):
        # Resolve a property reference where the properties block supplies it.
        # Unresolved references are kept verbatim so `is_pinned` reports False rather
        # than the caller mistaking `${x}` for a real version.
        version = properties.get(version[2:-1], version)

    scope = (text("scope") or "compile").lower()
    return MavenDependency(
        group_id=text("groupId"),
        artifact_id=artifact,
        version=version,
        scope=scope,
        dependency_type=_SCOPE_TYPES.get(scope, "runtime"),
        is_direct=is_direct,
        manifest_section=section,
        optional=(text("optional") or "").lower() == "true",
    )


def parse_gradle(content: bytes, path: str) -> list[MavenDependency]:
    """Textually match dependency declarations in a Gradle build script.

    Gradle scripts are programs, so this is best-effort by construction. A declaration
    built from variables or a version catalog is not recovered, and the orchestrator marks
    Gradle findings at lower confidence to reflect that. Under-reporting is the correct
    failure direction: executing the script to do better is not an option.
    """
    try:
        text = content.decode("utf-8", errors="replace")
    except Exception:
        return []

    out: list[MavenDependency] = []
    in_block_comment = False

    for raw in text.splitlines():
        line = raw
        if in_block_comment:
            if "*/" in line:
                line = line.split("*/", 1)[1]
                in_block_comment = False
            else:
                continue
        if "/*" in line:
            before, _, _ = line.partition("/*")
            line = before
            in_block_comment = "*/" not in raw.split("/*", 1)[1]
        line = line.split("//", 1)[0]
        if not line.strip():
            continue

        for m in _GRADLE_STRING_DEP.finditer(line):
            if m.group("config") not in _GRADLE_CONFIGS:
                continue
            parts = m.group("coord").split(":")
            group = parts[0] if len(parts) >= 2 else None
            artifact = parts[1] if len(parts) >= 2 else parts[0]
            version = parts[2] if len(parts) >= 3 else None
            config = m.group("config")
            out.append(
                MavenDependency(
                    group_id=group,
                    artifact_id=artifact,
                    version=version,
                    scope=config,
                    dependency_type=_GRADLE_CONFIGS[config],
                    is_direct=True,
                    manifest_section="gradle",
                )
            )

        map_match = _GRADLE_MAP_DEP.search(line)
        if map_match and map_match.group("config") in _GRADLE_CONFIGS:
            m = map_match
            config = m.group("config")
            out.append(
                MavenDependency(
                    group_id=m.group("group"),
                    artifact_id=m.group("name"),
                    version=m.group("version"),
                    scope=config,
                    dependency_type=_GRADLE_CONFIGS[config],
                    is_direct=True,
                    manifest_section="gradle",
                )
            )
    return out
