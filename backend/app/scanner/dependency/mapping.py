"""Package-to-knowledge-base lookup.

This module performs exactly one operation: given a package name and an ecosystem,
return the knowledge base's own ``LibraryEntry`` for it, or ``None``.

It is **not** a classifier. It assigns no quantum classification, no risk level and no
recommendation; it returns the KB's record and lets the assessment layer interpret it.
The distinction matters because the brief forbids a
``dependency_crypto_classifier.py`` -- and a lookup that returned a severity would be
exactly that, whatever it was named.

What a dependency declaration establishes
-----------------------------------------
That a library is **present**. Not that any algorithm is **used**. Listing
``jsonwebtoken`` in ``package.json`` means the library is available; whether RSA is
actually invoked is a question only the source scanner can answer.

So dependency evidence carries ``algorithm = None``, and the KB's ``provides_algorithms``
is recorded in ``extra`` as *capability* metadata. Converting capability into an observed
algorithm would fabricate evidence and would double-count against genuine source
findings in the CBOM.
"""

from __future__ import annotations

from dataclasses import dataclass

from ...knowledge.loader import KnowledgeBase
from ...knowledge.schema import LibraryEntry
from ...models.enums import CryptoRelevance

#: Ecosystem identifiers, matching the ``ecosystem`` field of KB library entries.
NPM = "npm"
PYPI = "pypi"
MAVEN = "maven"

ECOSYSTEMS = frozenset({NPM, PYPI, MAVEN})


@dataclass(frozen=True)
class PackageResolution:
    """What the knowledge base knows about one package.

    ``entry is None`` is a legitimate and common outcome: the KB has 14 library records,
    and a real project has hundreds of dependencies. An unmapped package is reported as
    ``crypto_relevance = unknown`` with review requested -- never guessed from its name.
    """

    package: str
    ecosystem: str
    entry: LibraryEntry | None
    knowledge_base_version: str

    @property
    def resolved(self) -> bool:
        return self.entry is not None

    @property
    def crypto_relevance(self) -> CryptoRelevance:
        """The KB's own relevance value, or UNKNOWN when unmapped.

        Deliberately not inferred from the package name. ``fast-sha256``,
        ``rsa-utils`` and ``mycrypto`` are name-only signals; treating them as
        crypto-relevant would be exactly the fabrication the architecture forbids, and
        the Stage 2 ``logger.createHash`` defect in another guise.
        """
        if self.entry is None:
            return CryptoRelevance.UNKNOWN
        try:
            return CryptoRelevance(self.entry.crypto_relevance)
        except ValueError:
            # The dataset carries a relevance value this build does not know. Reporting
            # UNKNOWN is honest; guessing would not be.
            return CryptoRelevance.UNKNOWN

    @property
    def capability_algorithms(self) -> tuple[str, ...]:
        """Algorithms the KB says this library *can* provide.

        Capability, not usage. Recorded as metadata so a reviewer can see why a library
        is interesting, and so a later stage can correlate it against source findings.
        """
        return tuple(self.entry.provides_algorithms) if self.entry else ()

    @property
    def pqc_support(self) -> bool | None:
        """Tri-state, from the KB. ``None`` means ECDAT has not established it -- which
        is genuinely different from ``False`` (established as unsupported)."""
        return self.entry.pqc_support if self.entry else None

    @property
    def library_id(self) -> str | None:
        return self.entry.id if self.entry else None

    @property
    def is_crypto_relevant(self) -> bool:
        """True when the KB says this library provides or uses cryptography.

        ``crypto_adjacent`` is excluded: a library that delegates TLS to OpenSSL is
        context worth recording, not a cryptographic implementation.
        """
        return self.crypto_relevance in (
            CryptoRelevance.PROVIDES_CRYPTO,
            CryptoRelevance.USES_CRYPTO,
        )


class PackageMapper:
    """Resolves package names against the loaded knowledge base."""

    def __init__(self, kb: KnowledgeBase) -> None:
        self._kb = kb

    def resolve(
        self, package: str, ecosystem: str, coordinate: str | None = None
    ) -> PackageResolution:
        """Look up a package, preferring an ecosystem-qualified match.

        The KB indexes libraries both bare and ecosystem-qualified, because the same
        package name can exist in two ecosystems (``crypto`` is a Node builtin and also
        a PyPI package). Trying the qualified form first means an npm lookup cannot
        accidentally resolve to a PyPI record.

        ``coordinate`` is the fully qualified Maven ``groupId:artifactId``. It is tried
        before the bare artifactId, and it also *rejects* a match: an artifactId alone is
        not an identity in Maven, since anyone may publish an artifact of any name under
        their own group. Resolving ``com.totally.unrelated:bcprov-jdk18on`` to Bouncy
        Castle because the artifactId matched would attribute a cryptographic library to
        a package that merely borrowed its name.
        """
        if coordinate:
            qualified = self._lookup(coordinate, ecosystem)
            if qualified is not None:
                return PackageResolution(
                    package=package,
                    ecosystem=ecosystem,
                    entry=qualified,
                    knowledge_base_version=self._kb.version,
                )

        entry = self._lookup(package, ecosystem)

        if entry is not None and coordinate and _group_conflicts(entry, coordinate):
            # The artifactId matched a known library, but under a different groupId than
            # the one the KB records. Same name, different publisher: unresolved.
            entry = None

        return PackageResolution(
            package=package,
            ecosystem=ecosystem,
            entry=entry,
            knowledge_base_version=self._kb.version,
        )

    def _lookup(self, name: str, ecosystem: str) -> LibraryEntry | None:
        """One name, tried ecosystem-qualified then bare, constrained to the ecosystem."""
        normalised = self._normalise(name, ecosystem)

        entry = self._kb.resolve_library(f"{ecosystem}:{normalised}")
        if entry is not None and entry.ecosystem == ecosystem:
            return entry

        bare = self._kb.resolve_library(normalised)
        # Accept a bare match only if it belongs to this ecosystem; otherwise the name
        # collided across ecosystems and the honest answer is unresolved.
        return bare if bare is not None and bare.ecosystem == ecosystem else None

    @staticmethod
    def _normalise(package: str, ecosystem: str) -> str:
        """Apply ecosystem naming conventions before lookup.

        Only conventions defined by the packaging ecosystems themselves -- this is
        nomenclature, not interpretation:

        * PyPI names are case-insensitive and treat ``-``, ``_`` and ``.`` as equivalent
          (PEP 503), so ``PyJWT`` and ``py-jwt`` are the same distribution.
        * npm scoped packages keep their ``@scope/`` prefix, which is part of the name.
        * Maven coordinates are ``groupId:artifactId``. KB entries are keyed on both
          forms, so the name is passed through unchanged and :meth:`resolve` decides
          which form to try.
        """
        name = package.strip()
        if ecosystem == PYPI:
            return name.lower().replace("_", "-").replace(".", "-")
        return name


def _group_conflicts(entry: LibraryEntry, coordinate: str) -> bool:
    """Does the KB record this artifact under a *different* groupId?

    Only decides when the KB actually states a group: if every recorded name for the
    entry is a bare artifactId, there is nothing to conflict with and the match stands.
    Reading the KB's own data -- no assumption about who publishes what.
    """
    if ":" not in coordinate:
        return False
    declared_group, _, artifact = coordinate.rpartition(":")

    known_groups = {
        name.rpartition(":")[0].lower()
        for name in entry.package_names
        if ":" in name and name.rpartition(":")[2].lower() == artifact.lower()
    }
    if not known_groups:
        return False
    return declared_group.lower() not in known_groups
