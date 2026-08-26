"""Data types shared by detection and normalization.

Extracted into their own module so that ``ast_base`` (which produces findings) and
``reconcile`` (which merges them) can both depend on the types without depending on
each other. The dependency direction is then explicit rather than circular.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from tree_sitter import Node

from ...models.enums import CryptoUsage


@dataclass
class SourceLocation:
    """A precise position in a file.

    Tree-sitter gives byte offsets and zero-based points; ECDAT reports one-based
    line and column because that is what editors and reviewers use.
    """

    file_path: str
    line: int
    column: int
    end_line: int
    end_column: int

    @classmethod
    def from_node(cls, node: Node, file_path: str) -> SourceLocation:
        return cls(
            file_path=file_path,
            line=node.start_point[0] + 1,
            column=node.start_point[1] + 1,
            end_line=node.end_point[0] + 1,
            end_column=node.end_point[1] + 1,
        )


@dataclass
class Finding:
    """A rule's output, before conversion to evidence.

    Deliberately a separate type from ``CryptoEvidence``: a rule produces observations
    with the fields it happened to determine, and the analyzer is responsible for
    assembling those into well-formed evidence. Keeping them apart means a rule cannot
    accidentally populate a field it has no basis for.
    """

    rule_id: str
    node: Node
    algorithm: str | None = None
    hash_algorithm: str | None = None
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None
    padding: str | None = None
    variant: str | None = None
    protocol: str | None = None
    library: str | None = None
    usage: CryptoUsage | None = None
    confidence: float = 0.8
    is_hardcoded: bool | None = None
    raw_token: str | None = None
    """The composite token exactly as written, when the finding came from one."""

    extra: dict[str, str | int | float | bool | None] = field(default_factory=dict)


@dataclass
class ImportTable:
    """What a file imported, so a call can be attributed to a library.

    ``createHash(...)`` alone does not say which library it came from. Tracking imports
    lets the analyzer report ``library="node:crypto"`` instead of guessing, and lets a
    rule require that the relevant module was actually imported -- which suppresses
    false positives from same-named methods on unrelated objects.
    """

    #: local alias -> module path, e.g. {"crypto": "node:crypto"}
    modules: dict[str, str] = field(default_factory=dict)
    #: local name -> (module, original name), e.g. {"createHash": ("node:crypto", "createHash")}
    symbols: dict[str, tuple[str, str]] = field(default_factory=dict)
    #: modules imported with a wildcard, whose public names are bound locally
    wildcard_modules: set[str] = field(default_factory=set)

    def original_name(self, local_name: str) -> str:
        """Resolve a local alias to the name it was imported under.

        `import { createHash as digest }` binds `digest` locally, but the rule tables
        are keyed on the API's real name. Without this, every aliased import silently
        went undetected -- the import table knew the mapping and the rules never
        consulted it.
        """
        entry = self.symbols.get(local_name)
        return entry[1] if entry is not None else local_name

    def module_for_symbol(self, name: str) -> str | None:
        entry = self.symbols.get(name)
        if entry is not None:
            return entry[0]
        return self.modules.get(name)

    def has_module(self, *candidates: str) -> bool:
        wanted = {c.lower() for c in candidates}
        for mod in (*self.modules.values(), *(m for m, _ in self.symbols.values())):
            low = mod.lower()
            if low in wanted or any(low.startswith(c + ".") for c in wanted):
                return True
        return False
