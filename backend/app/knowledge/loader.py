"""Knowledge-base loader: reads, validates and indexes the versioned datasets.

The loaded ``KnowledgeBase`` is immutable and carries its own version. Two versions
can be held in memory simultaneously, which is precisely what makes re-evaluation
demonstrable: assess evidence under 1.0.0, load 1.1.0, assess the same evidence
again, and diff -- with no rescan (invariant 6).

Design notes:

* Loading is strict. Any malformed dataset aborts the load (see ``errors``).
* Alias resolution is case-insensitive and rejects ambiguity, so classification is
  deterministic regardless of file order.
* Nothing here scores or classifies. The loader *serves* facts; interpretation is
  the risk engine's job.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel

from ..models.enums import CryptoUsage, QuantumClassification
from .errors import (
    DatasetNotFoundError,
    DuplicateEntryError,
    MalformedDatasetError,
    ManifestNotFoundError,
)
from .schema import (
    AlgorithmDataset,
    AlgorithmEntry,
    DatasetManifest,
    FirmwareSignature,
    FirmwareSignatureDataset,
    HardwareDataset,
    HardwareEntry,
    LibraryDataset,
    LibraryEntry,
    MigrationDataset,
    MigrationMapping,
    ProtocolDataset,
    ProtocolEntry,
    RiskRules,
)

logger = logging.getLogger(__name__)

_ModelT = TypeVar("_ModelT", bound=BaseModel)

MANIFEST_FILENAME = "manifest.json"

#: Guard against a pathological dataset file exhausting memory at load.
_MAX_DATASET_BYTES = 8 * 1024 * 1024


def _normalize_alias(name: str) -> str:
    """Fold an observed token into a lookup key.

    Case, spaces, hyphens and underscores are removed so that ``ML-KEM``,
    ``ml_kem`` and ``MLKEM`` all resolve. This is intentionally aggressive: scanners
    emit whatever the source code contained, and the knowledge base is the single
    place where that variability is reconciled (invariant 4).
    """
    return "".join(ch for ch in name.lower() if ch.isalnum())


@dataclass(frozen=True)
class AlgorithmFact:
    """A resolved algorithm together with the key-size band that applied.

    This is what the risk engine consumes. It is deliberately a *view* over the
    knowledge base rather than a copy of it, so the KB version that produced it is
    always available for the audit trail.
    """

    entry: AlgorithmEntry
    knowledge_base_version: str
    matched_alias: str
    key_size_band: str | None = None
    key_size_note: str | None = None

    @property
    def quantum_classification(self) -> QuantumClassification:
        return self.entry.quantum_classification

    @property
    def references(self) -> tuple[str, ...]:
        return tuple(
            f"{ref.label}" + (f" ({ref.url})" if ref.url else "")
            for ref in self.entry.references
        )


@dataclass(frozen=True)
class KnowledgeBase:
    """An immutable, versioned snapshot of ECDAT's cryptographic intelligence."""

    version: str
    schema_version: str
    name: str
    updated_at: str
    root_path: Path

    algorithms: tuple[AlgorithmEntry, ...] = ()
    protocols: tuple[ProtocolEntry, ...] = ()
    libraries: tuple[LibraryEntry, ...] = ()
    hardware: tuple[HardwareEntry, ...] = ()
    migrations: tuple[MigrationMapping, ...] = ()
    firmware_signatures: tuple[FirmwareSignature, ...] = ()
    risk_rules: RiskRules | None = None

    _algorithm_index: dict[str, AlgorithmEntry] = field(
        default_factory=dict, repr=False, compare=False
    )
    _algorithm_by_id: dict[str, AlgorithmEntry] = field(
        default_factory=dict, repr=False, compare=False
    )
    _protocol_index: dict[str, ProtocolEntry] = field(
        default_factory=dict, repr=False, compare=False
    )
    _library_index: dict[str, LibraryEntry] = field(
        default_factory=dict, repr=False, compare=False
    )
    _hardware_index: dict[str, HardwareEntry] = field(
        default_factory=dict, repr=False, compare=False
    )

    # -------------------------------------------------------------- properties
    @property
    def risk_model_version(self) -> str:
        """Version of the risk model. Distinct from the KB version: risk rules and
        algorithm facts evolve independently, and an assessment records both."""
        if self.risk_rules is None:
            raise MalformedDatasetError("risk_rules", "risk rules were not loaded")
        return self.risk_rules.risk_model_version

    # ----------------------------------------------------------------- lookups
    def resolve_algorithm(
        self,
        token: str | None,
        *,
        key_size: int | None = None,
    ) -> AlgorithmFact | None:
        """Resolve a raw observed token to a knowledge-base fact.

        Returns ``None`` when the token is unknown -- the caller must then produce
        an UNKNOWN classification with ``requires_review=True`` rather than guess
        (invariant 9).

        Resolution tries the whole token first, so a composite alias such as
        ``SHA256withRSA`` can be declared explicitly and win over a substring match.
        """
        if not token:
            return None

        key = _normalize_alias(token)
        entry = self._algorithm_index.get(key)

        if entry is None:
            entry = self._resolve_composite(key)

        if entry is None:
            return None

        band_label: str | None = None
        band_note: str | None = None
        if key_size is not None:
            band = entry.band_for(key_size)
            if band is not None:
                band_label = band.classical_strength
                band_note = band.note

        return AlgorithmFact(
            entry=entry,
            knowledge_base_version=self.version,
            matched_alias=token,
            key_size_band=band_label,
            key_size_note=band_note,
        )

    def _resolve_composite(self, normalized_token: str) -> AlgorithmEntry | None:
        """Match a composite token that names more than one primitive.

        Java's JCA and similar APIs use composite algorithm strings that name a
        hash *and* a signing algorithm: ``SHA256withRSA``, ``SHA1withDSA``. The
        cryptographically significant answer is the **signing** algorithm, not the
        hash -- ``SHA256withRSA`` is RSA (quantum-vulnerable via Shor), and
        resolving it to SHA-256 (quantum-impact) would silently under-report the
        finding. So the ``<hash>with<signer>`` form is parsed structurally and the
        signer half wins; a plain longest-substring match gets this backwards,
        because hash aliases are longer than "rsa".

        Falls back to a longest-alias substring match for non-``with`` composites
        such as ``AES/GCM/NoPadding`` or ``rsassapkcs1v15``. Ambiguous matches
        resolve to ``None`` so the caller must flag for review rather than guess
        (invariant 9).
        """
        # A keyed construction naming itself first ("PBKDF2WithHmacSHA256") is
        # reporting the OUTER construction; that is the informative answer, so it is
        # checked before the <hash>with<signer> split below.
        for prefix, entry in self._construction_prefixes():
            if normalized_token.startswith(prefix) and normalized_token != prefix:
                return entry

        # Structural case: "<hash>with<signer>" -- the signer determines exposure.
        if "with" in normalized_token:
            _, _, signer_part = normalized_token.rpartition("with")
            if signer_part:
                signer = self._algorithm_index.get(signer_part)
                if signer is not None:
                    return signer
                # The signer half may itself be composite, e.g. "...withrsaandmgf1".
                nested = self._longest_alias_match(signer_part)
                if nested is not None:
                    return nested

        return self._longest_alias_match(normalized_token)

    def _construction_prefixes(self) -> list[tuple[str, AlgorithmEntry]]:
        """Keyed constructions that may prefix an inner primitive name.

        Handles "HmacSHA1", "HmacSHA256", "PBKDF2WithHmacSHA256". The *construction*
        determines the security properties, not the inner hash: HMAC-SHA1 is not
        broken by the SHA-1 collision attacks, because HMAC does not rely on
        collision resistance alone. A longest-alias match cannot express this -- it
        resolves HmacSHA256 to sha256 (a longer alias) and HmacSHA1 to nothing (a
        length tie with hmac) -- so the prefix is matched structurally.

        Derived from the knowledge base rather than hardcoded: any algorithm whose
        family is a keyed construction (MAC or KDF) qualifies. Longest prefix first,
        so a more specific construction wins.
        """
        from ..models.enums import AlgorithmFamily

        prefixes: list[tuple[str, AlgorithmEntry]] = []
        for entry in self.algorithms:
            if entry.family not in (AlgorithmFamily.MAC, AlgorithmFamily.KDF):
                continue
            for alias in (*entry.names, entry.id):
                key = _normalize_alias(alias)
                if len(key) >= 3:
                    prefixes.append((key, entry))
        prefixes.sort(key=lambda p: len(p[0]), reverse=True)
        return prefixes

    def _longest_alias_match(self, normalized_token: str) -> AlgorithmEntry | None:
        """Longest declared alias contained in the token, or None if ambiguous.

        Aliases shorter than three characters are ignored to avoid spurious
        substring hits.
        """
        best: tuple[int, AlgorithmEntry] | None = None
        ambiguous = False

        for alias, entry in self._algorithm_index.items():
            if len(alias) < 3 or alias not in normalized_token:
                continue
            if best is None or len(alias) > best[0]:
                best = (len(alias), entry)
                ambiguous = False
            elif len(alias) == best[0] and entry.id != best[1].id:
                ambiguous = True

        if best is None or ambiguous:
            return None
        return best[1]

    def algorithm_by_id(self, algorithm_id: str) -> AlgorithmEntry | None:
        return self._algorithm_by_id.get(algorithm_id.lower())

    def resolve_protocol(self, token: str | None) -> ProtocolEntry | None:
        if not token:
            return None
        return self._protocol_index.get(_normalize_alias(token))

    def resolve_library(self, token: str | None) -> LibraryEntry | None:
        if not token:
            return None
        return self._library_index.get(_normalize_alias(token))

    def resolve_hardware(self, token: str | None) -> HardwareEntry | None:
        if not token:
            return None
        return self._hardware_index.get(_normalize_alias(token))

    def migrations_for(
        self, algorithm_id: str, role: CryptoUsage | None
    ) -> tuple[MigrationMapping, ...]:
        """Mappings applicable to an algorithm in a given role.

        Role filtering is the mechanism that stops a signature finding from being
        told to adopt a KEM. When the role is unknown, every mapping for the
        algorithm is returned and the caller must mark the result for review rather
        than pick one.
        """
        candidates = tuple(
            m for m in self.migrations if m.from_algorithm == algorithm_id.lower()
        )
        if role is None:
            return candidates
        exact = tuple(m for m in candidates if role in m.applicable_roles)
        return exact

    def stats(self) -> dict[str, int]:
        return {
            "algorithms": len(self.algorithms),
            "protocols": len(self.protocols),
            "libraries": len(self.libraries),
            "hardware": len(self.hardware),
            "migrations": len(self.migrations),
            "firmware_signatures": len(self.firmware_signatures),
            "risk_factors": len(self.risk_rules.factors) if self.risk_rules else 0,
        }


class KnowledgeBaseLoader:
    """Loads and validates a knowledge base from disk."""

    def __init__(self, root_path: Path | str) -> None:
        self.root_path = Path(root_path)

    # ------------------------------------------------------------------ public
    def load(self) -> KnowledgeBase:
        manifest = self._load_manifest()
        logger.info(
            "loading knowledge base '%s' version %s from %s",
            manifest.knowledge_base_name,
            manifest.version,
            self.root_path,
        )

        algorithms: list[AlgorithmEntry] = []
        for rel in manifest.datasets.get("algorithms", ()):
            data = self._read_json(rel)
            dataset = self._validate(rel, AlgorithmDataset, data)
            algorithms.extend(dataset.algorithms)

        protocols: list[ProtocolEntry] = []
        for rel in manifest.datasets.get("protocols", ()):
            dataset_p = self._validate(rel, ProtocolDataset, self._read_json(rel))
            protocols.extend(dataset_p.protocols)

        libraries: list[LibraryEntry] = []
        for rel in manifest.datasets.get("libraries", ()):
            dataset_l = self._validate(rel, LibraryDataset, self._read_json(rel))
            libraries.extend(dataset_l.libraries)

        hardware: list[HardwareEntry] = []
        for rel in manifest.datasets.get("hardware", ()):
            dataset_h = self._validate(rel, HardwareDataset, self._read_json(rel))
            hardware.extend(dataset_h.hardware)

        migrations: list[MigrationMapping] = []
        for rel in manifest.datasets.get("migration", ()):
            dataset_m = self._validate(rel, MigrationDataset, self._read_json(rel))
            migrations.extend(dataset_m.mappings)

        firmware_signatures: list[FirmwareSignature] = []
        for rel in manifest.datasets.get("firmware_signatures", ()):
            dataset_f = self._validate(
                rel, FirmwareSignatureDataset, self._read_json(rel)
            )
            firmware_signatures.extend(dataset_f.signatures)

        risk_rules: RiskRules | None = None
        for rel in manifest.datasets.get("risk", ()):
            risk_rules = self._validate(rel, RiskRules, self._read_json(rel))

        kb = KnowledgeBase(
            version=manifest.version,
            schema_version=manifest.schema_version,
            name=manifest.knowledge_base_name,
            updated_at=manifest.updated_at,
            root_path=self.root_path,
            algorithms=tuple(algorithms),
            protocols=tuple(protocols),
            libraries=tuple(libraries),
            hardware=tuple(hardware),
            migrations=tuple(migrations),
            firmware_signatures=tuple(firmware_signatures),
            risk_rules=risk_rules,
        )
        self._build_indexes(kb)
        self._check_referential_integrity(kb)
        logger.info("knowledge base %s loaded: %s", kb.version, kb.stats())
        return kb

    # ----------------------------------------------------------------- private
    def _load_manifest(self) -> DatasetManifest:
        path = self.root_path / MANIFEST_FILENAME
        if not path.is_file():
            raise ManifestNotFoundError(
                f"no {MANIFEST_FILENAME} at {self.root_path}. "
                "Set ECDAT_KNOWLEDGE_PATH to the knowledge base directory."
            )
        return self._validate(
            MANIFEST_FILENAME, DatasetManifest, self._read_json(MANIFEST_FILENAME)
        )

    def _read_json(self, relative_path: str) -> Any:
        path = (self.root_path / relative_path).resolve()

        # Path-traversal guard: a manifest entry must not escape the KB root.
        root = self.root_path.resolve()
        if not path.is_relative_to(root):
            raise MalformedDatasetError(
                relative_path, "dataset path escapes the knowledge base root"
            )
        if not path.is_file():
            raise DatasetNotFoundError(
                f"dataset '{relative_path}' declared in manifest but not found at {path}"
            )
        size = path.stat().st_size
        if size > _MAX_DATASET_BYTES:
            raise MalformedDatasetError(
                relative_path, f"dataset too large ({size} bytes)"
            )
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise MalformedDatasetError(relative_path, f"invalid JSON: {exc}") from exc
        except UnicodeDecodeError as exc:
            raise MalformedDatasetError(relative_path, f"not UTF-8: {exc}") from exc

    @staticmethod
    def _validate(
        relative_path: str, model: type[_ModelT], data: Any
    ) -> _ModelT:
        """Validate one dataset, re-raising schema errors with the file path.

        Generic over the model so callers keep their concrete types rather than
        receiving Any -- the loader is the only place dataset shapes are known,
        so losing the type here would erase it everywhere downstream.
        """
        try:
            return model.model_validate(data)
        except Exception as exc:
            raise MalformedDatasetError(relative_path, str(exc)) from exc

    @staticmethod
    def _build_indexes(kb: KnowledgeBase) -> None:
        """Build alias indexes, rejecting any ambiguity.

        A duplicate alias would make resolution order-dependent and therefore
        non-deterministic, so it is a hard error rather than a warning.
        """
        for entry in kb.algorithms:
            canonical = entry.id.lower()
            if canonical in kb._algorithm_by_id:
                raise DuplicateEntryError(f"duplicate algorithm id '{entry.id}'")
            kb._algorithm_by_id[canonical] = entry

            for alias in (*entry.names, entry.id, entry.display_name):
                key = _normalize_alias(alias)
                existing = kb._algorithm_index.get(key)
                if existing is not None and existing.id != entry.id:
                    raise DuplicateEntryError(
                        f"alias '{alias}' maps to both '{existing.id}' and "
                        f"'{entry.id}'; resolution would be non-deterministic"
                    )
                kb._algorithm_index[key] = entry

        for proto in kb.protocols:
            for alias in (*proto.names, proto.id):
                key = _normalize_alias(alias)
                existing_p = kb._protocol_index.get(key)
                if existing_p is not None and existing_p.id != proto.id:
                    raise DuplicateEntryError(
                        f"protocol alias '{alias}' is ambiguous between "
                        f"'{existing_p.id}' and '{proto.id}'"
                    )
                kb._protocol_index[key] = proto

        for lib in kb.libraries:
            for alias in (*lib.package_names, lib.id):
                # Libraries are namespaced per ecosystem, so the same package name
                # in two ecosystems is legitimate. Index both the bare name and the
                # qualified form; the bare name resolves to the first declaration
                # only when unambiguous.
                qualified = _normalize_alias(f"{lib.ecosystem}:{alias}")
                kb._library_index[qualified] = lib
                key = _normalize_alias(alias)
                existing_l = kb._library_index.get(key)
                if existing_l is None:
                    kb._library_index[key] = lib
                elif existing_l.id != lib.id:
                    # Ambiguous bare name: drop it so callers must qualify by
                    # ecosystem rather than receive an arbitrary match.
                    kb._library_index.pop(key, None)

        for hw in kb.hardware:
            for alias in (*hw.names, hw.id):
                key = _normalize_alias(alias)
                existing_h = kb._hardware_index.get(key)
                if existing_h is not None and existing_h.id != hw.id:
                    raise DuplicateEntryError(
                        f"hardware alias '{alias}' is ambiguous between "
                        f"'{existing_h.id}' and '{hw.id}'"
                    )
                kb._hardware_index[key] = hw

    @staticmethod
    def _check_referential_integrity(kb: KnowledgeBase) -> None:
        """Verify cross-dataset references resolve.

        A migration mapping pointing at a non-existent algorithm id would surface
        to a user as a recommendation to adopt something ECDAT knows nothing about.
        Catching it at load time keeps that out of the product entirely.
        """
        known_ids = set(kb._algorithm_by_id)

        for mapping in kb.migrations:
            if mapping.from_algorithm not in known_ids:
                raise MalformedDatasetError(
                    "migration/pqc_mappings.json",
                    f"mapping '{mapping.mapping_id}' references unknown "
                    f"from_algorithm '{mapping.from_algorithm}'",
                )
            for target in mapping.target_algorithms:
                if target not in known_ids:
                    raise MalformedDatasetError(
                        "migration/pqc_mappings.json",
                        f"mapping '{mapping.mapping_id}' references unknown "
                        f"target algorithm '{target}'",
                    )

        for proto in kb.protocols:
            for implied in proto.implied_algorithms:
                if implied not in known_ids:
                    raise MalformedDatasetError(
                        "protocols",
                        f"protocol '{proto.id}' implies unknown algorithm '{implied}'",
                    )

        for lib in kb.libraries:
            for provided in lib.provides_algorithms:
                if provided not in known_ids:
                    raise MalformedDatasetError(
                        "libraries",
                        f"library '{lib.id}' provides unknown algorithm '{provided}'",
                    )

        for hw in kb.hardware:
            for supported in hw.supported_algorithms:
                if supported not in known_ids:
                    raise MalformedDatasetError(
                        "hardware",
                        f"hardware '{hw.id}' supports unknown algorithm '{supported}'",
                    )


def load_knowledge_base(root_path: Path | str) -> KnowledgeBase:
    """Convenience wrapper around :class:`KnowledgeBaseLoader`."""
    return KnowledgeBaseLoader(root_path).load()
