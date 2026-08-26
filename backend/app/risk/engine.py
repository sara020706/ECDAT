"""Risk engine -- deterministic, data-driven scoring.

Every number this module produces comes from ``knowledge/risk/risk_rules.json``.
There are no severity literals in this file, and adding one would violate
invariant 7. Grep for a hardcoded score here and you have found a bug.

Determinism is a hard requirement: the same (evidence, fact, context, rules) must
always yield the same score, because re-evaluation compares scores across knowledge
base versions and a nondeterministic engine would make that diff meaningless.

Stage 1 delivers the interface plus a working implementation of scoring and
classification. Migration recommendation lands in :mod:`app.risk.migration`
(Stage 5); the hook is present here so the assessment shape is stable now.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from ..knowledge.loader import AlgorithmFact, KnowledgeBase
from ..knowledge.schema import RiskRules
from ..models.assessment import (
    AssetContext,
    CryptoAssessment,
    ExplanationStep,
    FactorContribution,
)
from ..models.enums import (
    AlgorithmFamily,
    CryptoUsage,
    QuantumClassification,
    RiskLevel,
)
from ..models.evidence import CryptoEvidence

logger = logging.getLogger(__name__)

#: Factor ids the engine knows how to supply a value for. A rules file naming a
#: factor outside this set is a configuration error rather than something to
#: silently score at its default.
SUPPORTED_FACTORS = frozenset(
    {
        "quantum_classification",
        "data_lifetime",
        "business_criticality",
        "exposure",
        "crypto_role",
        "migration_complexity",
        "key_strength",
    }
)


@dataclass(frozen=True)
class RiskResult:
    """Scoring outcome, separated from the persisted assessment."""

    score: int
    level: RiskLevel
    factors: tuple[FactorContribution, ...]
    requires_review: bool
    review_reasons: tuple[str, ...]
    weighted_sum: float = 0.0
    """Score before the quantum exposure gate was applied."""

    gate_multiplier: float = 1.0
    gate_rationale: str | None = None


class RiskEngine:
    """Scores evidence against the loaded risk model.

    Holds no mutable state, so it is safe to share across requests.
    """

    def __init__(self, kb: KnowledgeBase) -> None:
        if kb.risk_rules is None:
            raise ValueError("knowledge base has no risk rules loaded")
        self._kb = kb
        self._rules: RiskRules = kb.risk_rules
        self._validate_factors()

    # ------------------------------------------------------------------ public
    @property
    def risk_model_version(self) -> str:
        return self._rules.risk_model_version

    @property
    def knowledge_base_version(self) -> str:
        return self._kb.version

    def assess(
        self,
        evidence: CryptoEvidence,
        fact: AlgorithmFact | None = None,
        context: AssetContext | None = None,
    ) -> CryptoAssessment:
        """Produce a complete, versioned assessment of one evidence row.

        ``fact`` may be omitted, in which case the engine resolves it from the
        knowledge base using the evidence's raw token (invariant 4). Passing it
        explicitly lets a caller reuse a resolution it already performed.
        """
        if fact is None:
            fact = self._kb.resolve_algorithm(
                evidence.algorithm, key_size=evidence.key_size
            )
        ctx = context or AssetContext.unspecified()

        review_reasons: list[str] = []
        explanation: list[ExplanationStep] = []

        # ---------------------------------------------------- 1. resolution
        if fact is None:
            classification = QuantumClassification.UNKNOWN
            family = AlgorithmFamily.UNKNOWN
            resolved_id: str | None = None
            rationale: str | None = None
            resolved_usage = evidence.usage
            review_reasons.append(
                f"Knowledge base {self._kb.version} could not resolve the observed "
                f"token {evidence.algorithm!r}; no classification is asserted."
            )
            explanation.append(
                ExplanationStep(
                    step="resolution",
                    statement=(
                        f"Observed token {evidence.algorithm or 'none'!r} at "
                        f"{evidence.locator} did not match any algorithm in "
                        f"knowledge base {self._kb.version}. Classification is "
                        f"UNKNOWN and the finding is flagged for review rather than "
                        f"being assigned a guessed value."
                    ),
                    source=f"knowledge base {self._kb.version}",
                )
            )
        else:
            classification = fact.quantum_classification
            family = fact.entry.family
            resolved_id = fact.entry.id
            rationale = fact.entry.quantum_rationale
            resolved_usage = self._resolve_usage(evidence, fact)
            explanation.append(
                ExplanationStep(
                    step="resolution",
                    statement=(
                        f"Observed token {fact.matched_alias!r} resolved to "
                        f"{fact.entry.display_name} (id {fact.entry.id}, family "
                        f"{fact.entry.family.value})."
                        + (
                            f" Key size {evidence.key_size} falls in the "
                            f"{fact.key_size_band!r} classical strength band."
                            if fact.key_size_band
                            else ""
                        )
                    ),
                    source=f"knowledge base {self._kb.version}",
                )
            )
            explanation.append(
                ExplanationStep(
                    step="quantum_classification",
                    statement=(
                        f"{fact.entry.display_name} is classified "
                        f"{classification.value}. {rationale or ''}".strip()
                    ),
                    source=f"knowledge base {self._kb.version}",
                    references=fact.references,
                )
            )
            if evidence.key_size is None and fact.entry.key_size_bands:
                review_reasons.append(
                    "Key size could not be determined from the evidence, so no "
                    "classical strength band was applied."
                )

        # -------------------------------------------------------- 2. scoring
        result = self._score(
            classification=classification,
            role=resolved_usage,
            context=ctx,
            fact=fact,
        )
        review_reasons.extend(result.review_reasons)

        explanation.append(
            ExplanationStep(
                step="risk",
                statement=self._describe_score(result),
                source=f"risk_rules.json v{self._rules.risk_model_version}",
            )
        )

        requires_review = bool(review_reasons)

        # UNKNOWN always requires review; the model asserts this too, but making it
        # explicit here keeps the reason list meaningful rather than empty.
        if classification is QuantumClassification.UNKNOWN and not review_reasons:
            review_reasons.append("Quantum classification is UNKNOWN.")
            requires_review = True

        return CryptoAssessment(
            evidence_id=evidence.evidence_id,
            knowledge_base_version=self._kb.version,
            risk_model_version=self._rules.risk_model_version,
            resolved_algorithm=resolved_id,
            algorithm_family=family,
            resolved_usage=resolved_usage,
            quantum_classification=classification,
            quantum_rationale=rationale,
            risk_score=result.score,
            risk_level=result.level,
            risk_factors=result.factors,
            recommendation=None,  # populated by MigrationEngine in Stage 5
            explanation=tuple(explanation),
            asset_context=ctx,
            requires_review=requires_review,
            review_reasons=tuple(review_reasons),
        )

    # ----------------------------------------------------------------- private
    def _validate_factors(self) -> None:
        """Warn about rules factors the engine cannot supply a value for.

        A warning rather than a failure: an unsupported factor still scores at its
        documented default, which is safe. Failing to load would take the whole
        service down over a forward-compatible rules file.
        """
        unknown = {f.factor_id for f in self._rules.factors} - SUPPORTED_FACTORS
        if unknown:
            logger.warning(
                "risk model %s declares factors this engine cannot supply values "
                "for: %s. They will score at their documented defaults.",
                self._rules.risk_model_version,
                sorted(unknown),
            )

    def _score(
        self,
        classification: QuantumClassification,
        role: CryptoUsage | None,
        context: AssetContext,
        fact: AlgorithmFact | None,
    ) -> RiskResult:
        """Weighted-sum scoring. Every contribution is recorded for audit."""
        observed = self._observed_values(classification, role, context, fact)

        contributions: list[FactorContribution] = []
        review_reasons: list[str] = []
        total = 0.0

        for rule in self._rules.factors:
            raw_value = observed.get(rule.factor_id)
            value_rule, was_defaulted = rule.score_for(raw_value)
            contribution = rule.weight * value_rule.score
            total += contribution

            contributions.append(
                FactorContribution(
                    factor_id=rule.factor_id,
                    label=rule.label,
                    observed_value=value_rule.value,
                    weight=rule.weight,
                    raw_score=value_rule.score,
                    contribution=round(contribution, 4),
                    rationale=value_rule.rationale,
                    was_defaulted=was_defaulted,
                )
            )

            if was_defaulted and rule.triggers_review_when_defaulted:
                review_reasons.append(
                    f"Factor {rule.label!r} used its documented default "
                    f"({rule.default_value!r}) because no value was available; "
                    f"the score rests on an assumption rather than on evidence."
                )

        weighted_sum = max(0.0, min(100.0, total))

        # Quantum exposure gate: contextual factors amplify existing quantum
        # exposure rather than creating it. Without this, an ML-KEM finding in a
        # critical public system scores HIGH purely from context, which misstates
        # what the score means. Rationale lives in risk_rules.json.
        multiplier = 1.0
        gate_rationale: str | None = None
        gate = self._rules.quantum_exposure_gate
        if gate is not None:
            entry = gate.multiplier_for(classification.value)
            if entry is not None:
                multiplier = entry.multiplier
                gate_rationale = entry.rationale
            else:
                logger.warning(
                    "risk model %s defines no gate multiplier for classification "
                    "%s; defaulting to 1.0 (no damping).",
                    self._rules.risk_model_version,
                    classification.value,
                )

        # Scale each contribution by the same multiplier so the reported breakdown
        # still reconciles with the headline score. A breakdown that did not add up
        # would silently break the explainability contract.
        if multiplier != 1.0:
            contributions = [
                c.model_copy(
                    update={"contribution": round(c.contribution * multiplier, 4)}
                )
                for c in contributions
            ]

        score = int(round(max(0.0, min(100.0, weighted_sum * multiplier))))
        level = RiskLevel(self._rules.level_for(float(score)))

        return RiskResult(
            score=score,
            level=level,
            factors=tuple(contributions),
            requires_review=bool(review_reasons),
            review_reasons=tuple(review_reasons),
            weighted_sum=round(weighted_sum, 4),
            gate_multiplier=multiplier,
            gate_rationale=gate_rationale,
        )

    def _observed_values(
        self,
        classification: QuantumClassification,
        role: CryptoUsage | None,
        context: AssetContext,
        fact: AlgorithmFact | None,
    ) -> dict[str, str | None]:
        """Map engine inputs onto risk-rules factor values.

        Returning ``None`` for a factor means "no value available"; the rule then
        applies its documented default and the contribution is marked as defaulted.
        """
        return {
            "quantum_classification": classification.value,
            "data_lifetime": self._context_value(context.data_lifetime.value),
            "business_criticality": self._context_value(
                context.business_criticality.value
            ),
            "exposure": self._context_value(context.exposure.value),
            "crypto_role": role.value if role else None,
            "migration_complexity": self._migration_complexity(fact, role),
            "key_strength": fact.key_size_band if fact else None,
        }

    @staticmethod
    def _context_value(value: str) -> str | None:
        """Treat an explicit 'unknown' as absent so the default path is taken.

        The rules file defines an explicit ``unknown`` value for these factors, so
        either path scores identically; routing through the default marks the
        contribution as defaulted, which is what the explanation needs to say.
        """
        return None if value == "unknown" else value

    def _migration_complexity(
        self, fact: AlgorithmFact | None, role: CryptoUsage | None
    ) -> str | None:
        """Derive migration complexity from knowledge base mapping metadata.

        Phase 1 limitation, documented in risk_rules.json: this reflects what the
        knowledge base says about the migration class, not measured analysis of the
        target codebase. Hardware-bound cryptography is the clearest high-complexity
        signal available without such analysis.
        """
        if fact is None:
            return None
        mappings = self._kb.migrations_for(fact.entry.id, role)
        if not mappings:
            return None

        # A hybrid strategy implies protocol-level coordination, which is the
        # highest-effort class ECDAT can infer from mapping metadata alone.
        strategies = {m.strategy.value for m in mappings}
        if "hybrid" in strategies:
            return "high"
        if "parameter_upgrade" in strategies:
            return "low"
        if "no_action" in strategies:
            return "low"
        return "medium"

    @staticmethod
    def _resolve_usage(
        evidence: CryptoEvidence, fact: AlgorithmFact
    ) -> CryptoUsage | None:
        """Determine the cryptographic role.

        Scanner-observed usage wins when present, since it reflects the actual call
        site. Otherwise, if the knowledge base lists exactly one role for the
        algorithm, that role is unambiguous and safe to adopt. A multi-role
        algorithm with no observed usage stays ``None`` -- guessing between
        signature and key establishment would change the migration target, so the
        honest answer is to leave it unset and let the default path flag it.
        """
        if evidence.usage is not None and evidence.usage is not CryptoUsage.UNKNOWN:
            return evidence.usage
        if len(fact.entry.roles) == 1:
            return fact.entry.roles[0]
        return None

    def _describe_score(self, result: RiskResult) -> str:
        top = sorted(result.factors, key=lambda f: f.contribution, reverse=True)[:3]
        parts = ", ".join(
            f"{f.label} ({f.observed_value}) contributed {f.contribution:.1f}"
            for f in top
        )
        text = (
            f"Risk score {result.score}/100 ({result.level.value}) under risk model "
            f"{self._rules.risk_model_version}. Largest contributors: {parts}. "
            f"Score is the weighted sum of {len(result.factors)} factors defined in "
            f"risk_rules.json; weights sum to 1.0 so 100 is the maximum."
        )
        if result.gate_multiplier != 1.0:
            text += (
                f" A quantum exposure gate multiplier of {result.gate_multiplier} "
                f"was applied to the weighted sum of {result.weighted_sum:.1f}"
                + (f": {result.gate_rationale}" if result.gate_rationale else ".")
            )
        return text
