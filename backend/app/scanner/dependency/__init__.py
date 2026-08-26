"""Dependency scanner: manifests -> raw evidence.

What a dependency declaration establishes
-----------------------------------------
That a library is **present**. Not that any algorithm is **used**.

So every dependency finding carries ``algorithm = None``. The knowledge base's
``provides_algorithms`` is recorded in ``extra`` as *capability* metadata, never promoted
to an observed algorithm. Promoting it would fabricate evidence and would double-count
against genuine source findings in the CBOM -- a project that lists ``jsonwebtoken`` and
never calls it would otherwise appear to use RSA.

Four independent fields
-----------------------
``dependency_status``, ``crypto_relevance``, ``known_vulnerability`` and
``quantum_relevance`` stay separate, because they answer different questions:

* An **outdated** package is not thereby cryptographically vulnerable.
* A **crypto-relevant** package is not thereby a finding.
* A package with a **crypto-sounding name** is neither.

``known_vulnerability`` is left unpopulated in this stage: there is no CVE feed, and
inventing vulnerability data would be worse than the documented gap.

This scanner performs no classification. It emits observations; the versioned knowledge
base and the risk engine interpret them.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from pathlib import Path

from pydantic import ValidationError

from ...knowledge.loader import KnowledgeBase
from ...models.enums import DependencyStatus, DetectionMethod, SourceType
from ...models.evidence import CryptoEvidence
from ..base import BaseScanner, ScanContext, ScanOutcome
from ..findings import RawFinding
from ..reconcile import dedupe_exact, reconcile
from .mapping import MAVEN, NPM, PYPI, PackageMapper, PackageResolution
from .maven import MavenDependency, parse_gradle, parse_pom
from .npm import NpmDependency, parse_package_json, parse_package_lock
from .pypi import (
    PythonDependency,
    parse_poetry_lock,
    parse_pyproject,
    parse_requirements,
)

logger = logging.getLogger(__name__)

__all__ = ["DependencyScanner"]

#: Filename -> (ecosystem, parser, rule id, confidence).
#:
#: Confidence is *detection* certainty about the declaration, never severity. A lockfile
#: states a resolved version as fact (0.97); a Gradle script is a program matched
#: textually, so a declaration built from variables may be missed (0.70).
_MANIFESTS: dict[str, tuple[str, str, str, float]] = {
    "package.json": (NPM, "package_json", "DEP-NPM-MANIFEST-001", 0.95),
    "package-lock.json": (NPM, "package_lock", "DEP-NPM-LOCKFILE-001", 0.97),
    "requirements.txt": (PYPI, "requirements", "DEP-PYPI-REQUIREMENTS-001", 0.95),
    "pyproject.toml": (PYPI, "pyproject", "DEP-PYPI-PYPROJECT-001", 0.95),
    "poetry.lock": (PYPI, "poetry_lock", "DEP-PYPI-POETRYLOCK-001", 0.97),
    "pom.xml": (MAVEN, "pom", "DEP-MAVEN-POM-001", 0.95),
    "build.gradle": (MAVEN, "gradle", "DEP-MAVEN-GRADLE-001", 0.70),
    "build.gradle.kts": (MAVEN, "gradle", "DEP-MAVEN-GRADLE-001", 0.70),
}

#: `requirements-dev.txt`, `requirements/prod.txt` and similar all count.
_REQUIREMENTS_PREFIX = "requirements"


#: Field length cap for untrusted values. The evidence model bounds these fields, and a
#: pathological manifest or binary can exceed them -- a 10,000-character package name is
#: not a real package, but it must not be able to abort a scan. Truncating preserves the
#: finding; letting the validation error escape would discard every other finding in the
#: run.
_MAX_FIELD = 240


def _bounded(value: str | None) -> str | None:
    """Truncate an untrusted string to fit the evidence model's field limits."""
    if value is None:
        return None
    if len(value) <= _MAX_FIELD:
        return value
    return value[: _MAX_FIELD - 3] + "..."


_MANIFEST_EXTENSIONS = frozenset(
    {".json", ".txt", ".toml", ".lock", ".xml", ".gradle", ".kts"}
)


class DependencyScanner(BaseScanner):
    """Discovers declared dependencies and what the knowledge base knows about them."""

    name = "dependency"
    #: Not language-scoped: a repository's manifests are found regardless of which
    #: source languages a scan requested.
    supported_languages = ()

    def __init__(self, kb: KnowledgeBase) -> None:
        # The knowledge base is needed for *lookup*, not classification. The scanner
        # reads library records; it never assigns a quantum status or a risk level.
        self._mapper = PackageMapper(kb)
        self._kb_version = kb.version

    # ------------------------------------------------------------------- public
    def scan(self, ctx: ScanContext) -> ScanOutcome:
        outcome = ScanOutcome()
        started = time.monotonic()

        findings: list[RawFinding] = []
        for path, data in self.iter_files(ctx, _MANIFEST_EXTENSIONS, outcome):
            spec = self._manifest_spec(path)
            if spec is None:
                # A file with a matching extension that is not a manifest we handle.
                # Not counted as a skip: it was never a candidate.
                outcome.files_examined -= 1
                continue

            ecosystem, kind, rule_id, confidence = spec
            rel = self.relative_locator(ctx.root_path, path)
            parsed = self._parse(kind, data, rel)

            if not parsed:
                # Distinguish "no dependencies declared" from "could not parse". An
                # unparseable manifest is a coverage gap and must be visible.
                if data.strip():
                    outcome.note_skip(f"unparseable_{kind}")
                continue

            findings.extend(
                self._to_findings(parsed, ecosystem, rel, rule_id, confidence)
            )

        # Same normalization mechanism as the source scanner, with the identity that
        # fits manifest evidence.
        reconciled = reconcile(
            dedupe_exact(findings, key=_exact_key),
            identity=_identity,
            sort_key=_sort_key,
            non_transferable=NON_TRANSFERABLE_EXTRA,
        )
        # Per-finding conversion: a finding the evidence model rejects is a rule bug,
        # and it must not take the whole scan down with it. The failure is recorded so
        # it surfaces rather than hiding.
        for finding in reconciled:
            try:
                outcome.evidence.append(self._to_evidence(finding, ctx))
            except ValidationError as exc:
                logger.debug(
                    "rule %s produced invalid evidence: %s", finding.rule_id, exc
                )
                outcome.errors.append(
                    f"rule {finding.rule_id} produced invalid evidence at "
                    f"{finding.locator[:80]}"
                )

        elapsed = int((time.monotonic() - started) * 1000)
        logger.info(
            "dependency scan complete: %d evidence from %d manifests in %dms",
            len(outcome.evidence),
            outcome.files_examined,
            elapsed,
        )
        outcome.skip_reasons.setdefault("_duration_ms", elapsed)
        return outcome

    # ------------------------------------------------------------------ parsing
    @staticmethod
    def _manifest_spec(path: Path) -> tuple[str, str, str, float] | None:
        name = path.name.lower()
        if name in _MANIFESTS:
            return _MANIFESTS[name]
        # requirements-dev.txt, requirements/base.txt, requirements.prod.txt ...
        if name.startswith(_REQUIREMENTS_PREFIX) and name.endswith(".txt"):
            return _MANIFESTS["requirements.txt"]
        return None

    @staticmethod
    def _parse(kind: str, data: bytes, rel: str) -> list:
        """Dispatch to the parser for this manifest kind.

        A parser raising on untrusted input is caught and reported as no dependencies,
        so one malformed manifest cannot abort a repository scan.
        """
        parsers: dict[str, Callable[[bytes, str], list]] = {
            "package_json": parse_package_json,
            "package_lock": parse_package_lock,
            "requirements": parse_requirements,
            "pyproject": parse_pyproject,
            "poetry_lock": parse_poetry_lock,
            "pom": parse_pom,
            "gradle": parse_gradle,
        }
        parser = parsers.get(kind)
        if parser is None:
            return []
        try:
            return parser(data, rel)
        except Exception as exc:
            logger.debug("%s parse raised for %s: %s", kind, rel, exc)
            return []

    # ----------------------------------------------------------------- findings
    def _to_findings(
        self,
        parsed: list,
        ecosystem: str,
        manifest_path: str,
        rule_id: str,
        confidence: float,
    ) -> list[RawFinding]:
        out: list[RawFinding] = []
        for dep in parsed:
            name = getattr(dep, "name", None)
            if not name:
                continue

            # The Maven coordinate is passed *into* the lookup rather than tried as a
            # fallback afterwards. It has to be, because it both resolves a match and
            # rejects one: an artifactId alone is not an identity in Maven.
            coordinate = (
                dep.coordinate
                if ecosystem == MAVEN
                and isinstance(dep, MavenDependency)
                and dep.group_id
                else None
            )
            resolution = self._mapper.resolve(name, ecosystem, coordinate)

            out.append(
                self._build_finding(
                    dep, resolution, ecosystem, manifest_path, rule_id, confidence
                )
            )
        return out

    def _build_finding(
        self,
        dep,
        resolution: PackageResolution,
        ecosystem: str,
        manifest_path: str,
        rule_id: str,
        confidence: float,
    ) -> RawFinding:
        version = getattr(dep, "version", None)
        name = dep.name

        extra: dict[str, str | int | float | bool | None] = {
            "ecosystem": ecosystem,
            "dependency_type": getattr(dep, "dependency_type", None),
            "manifest_section": getattr(
                dep, "manifest_section", getattr(dep, "section", None)
            ),
            "dependency_status": self._status(dep).value,
            "crypto_relevance": resolution.crypto_relevance.value,
            "knowledge_base_version": resolution.knowledge_base_version,
        }

        is_direct = getattr(dep, "is_direct", None)
        if is_direct is not None:
            extra["is_direct"] = bool(is_direct)

        specifier = getattr(dep, "version_specifier", None)
        if specifier:
            extra["version_specifier"] = specifier
        resolved = getattr(dep, "resolved_version", None)
        if resolved:
            extra["resolved_version"] = resolved

        if resolution.resolved:
            extra["resolved_library_id"] = resolution.library_id
            # Capability, explicitly labelled. Not an observed algorithm.
            if resolution.capability_algorithms:
                extra["kb_capability_algorithms"] = ",".join(
                    resolution.capability_algorithms
                )
            if resolution.pqc_support is not None:
                extra["kb_pqc_support"] = resolution.pqc_support
        else:
            # No KB record. The package name alone is not evidence of anything
            # cryptographic, so this is flagged for review rather than guessed at.
            extra["requires_review"] = True
            extra["review_reason"] = (
                f"package {name!r} has no entry in knowledge base "
                f"{resolution.knowledge_base_version}; cryptographic relevance is "
                f"undetermined"
            )

        # Ecosystem-specific provenance worth keeping.
        if isinstance(dep, MavenDependency):
            extra["maven_coordinate"] = dep.coordinate
            extra["maven_scope"] = dep.scope
            if dep.optional:
                extra["optional"] = True
        elif isinstance(dep, NpmDependency) and dep.integrity:
            extra["lockfile_integrity_present"] = True
        elif isinstance(dep, PythonDependency):
            if dep.extras:
                extra["extras"] = ",".join(dep.extras)
            if dep.marker:
                extra["environment_marker"] = dep.marker

        locator = f"{manifest_path}:{name}" + (f"@{version}" if version else "")

        return RawFinding(
            rule_id=rule_id,
            locator=locator,
            file_path=manifest_path,
            library=name,
            library_version=version,
            # No algorithm. A manifest declares availability, not usage.
            algorithm=None,
            raw_evidence=self._raw_evidence(dep, name, version),
            confidence=confidence,
            extra=extra,
        )

    @staticmethod
    def _raw_evidence(dep, name: str, version: str | None) -> str:
        """The declaration as it appeared, reconstructed compactly."""
        if isinstance(dep, MavenDependency):
            return f"{dep.coordinate}:{dep.version or 'unspecified'} (scope={dep.scope})"
        spec = getattr(dep, "version_specifier", None)
        if spec:
            return f"{name} {spec}"
        return f"{name}@{version}" if version else name

    @staticmethod
    def _status(dep) -> DependencyStatus:
        """Lifecycle status of the declaration.

        Only ``UNPINNED`` and ``UNKNOWN`` are assertable without a package registry.
        ``OUTDATED`` would require knowing the latest release, and a scanner makes no
        network requests -- so it is reported as ``UNKNOWN`` rather than assumed. That is
        the honest answer, and it keeps this field from implying a judgement the scanner
        cannot support.
        """
        is_pinned = getattr(dep, "is_pinned", None)
        if is_pinned is False:
            return DependencyStatus.UNPINNED
        return DependencyStatus.UNKNOWN

    # ----------------------------------------------------------------- evidence
    def _to_evidence(self, f: RawFinding, ctx: ScanContext) -> CryptoEvidence:
        return CryptoEvidence(
            scan_id=ctx.scan_id,
            source_type=SourceType.DEPENDENCY,
            locator=_bounded(f.locator) or f.rule_id,
            file_path=_bounded(f.file_path),
            component=ctx.component,
            algorithm=None,
            library=_bounded(f.library),
            library_version=_bounded(f.library_version),
            detection_method=DetectionMethod.MANIFEST,
            raw_evidence=f.raw_evidence or f.locator,
            confidence=f.confidence,
            rule_id=f.rule_id,
            extra=f.extra,
        )


# --------------------------------------------------------------------- identity
#: ``extra`` keys describing one specific *declaration* rather than the package. Never
#: transferable between findings -- see :func:`app.scanner.reconcile.reconcile`. An
#: earlier version merged every declaration of a package within a manifest, which moved
#: one declaration's extras onto another: a pinned ``cryptography==41.0.0`` inherited the
#: ``ssh`` extra and the ``sys_platform == "win32"`` marker from a second, unrelated
#: declaration, stating attributes the pinned declaration does not have.
NON_TRANSFERABLE_EXTRA = frozenset(
    {
        "version_specifier",
        "resolved_version",
        "extras",
        "environment_marker",
        "manifest_section",
        "dependency_type",
        "dependency_status",
        "maven_scope",
        "maven_coordinate",
        "optional",
        "is_direct",
        "lockfile_integrity_present",
        "requires_review",
        "review_reason",
    }
)


def _identity(f: RawFinding) -> tuple[object, ...]:
    """Two findings describe the same dependency when they are the same *declaration*.

    Version, manifest section and Maven coordinate are all part of the key, because each
    distinguishes a genuinely different declaration:

    * ``cryptography==41.0.0`` and ``cryptography[ssh]>=3.0`` in one requirements file
      are two declarations with two different constraints.
    * ``jsonwebtoken`` in ``dependencies`` and in ``devDependencies`` are two facts about
      two build contexts.
    * ``org.bouncycastle:bcprov-jdk18on`` and ``com.acme:bcprov-jdk18on`` are two
      different artifacts that merely share an artifactId.

    An earlier version keyed on ``(file, package)`` alone, intending to surface a
    duplicate declaration as one finding carrying both. It did not: the merge kept one
    version and silently discarded the other, so a declared dependency vanished from the
    evidence. Keeping them separate reports what the manifest actually says.
    """
    return (
        f.file_path or "",
        (f.library or "").lower(),
        f.library_version or "",
        str(f.extra.get("manifest_section") or ""),
        str(f.extra.get("maven_coordinate") or ""),
    )


def _sort_key(f: RawFinding) -> tuple[object, ...]:
    return (f.file_path or "", (f.library or "").lower(), f.rule_id)


def _exact_key(f: RawFinding) -> tuple[object, ...]:
    return (f.rule_id, f.locator)
