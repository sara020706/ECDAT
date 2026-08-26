"""CBOM assembly: evidence + assessment -> a versioned Cryptographic Bill of Materials.

The CBOM is a *view*, not a new representation of findings. It pairs immutable evidence
with the assessment currently made of it and records the versions that produced that
assessment. Nothing here classifies: every cryptographic judgement in a CBOM came from
the versioned knowledge base and the risk engine.
"""

from .builder import CBOMBuilder, build_cbom
from .normalize import (
    CorrelationGroup,
    corroboration_index,
    deduplicate_within_source,
    group_by_mechanism,
)

__all__ = [
    "CBOMBuilder",
    "CorrelationGroup",
    "build_cbom",
    "corroboration_index",
    "deduplicate_within_source",
    "group_by_mechanism",
]
