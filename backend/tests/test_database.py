"""Database schema tests.

The PostgreSQL schema is where several invariants become structurally enforced
rather than merely intended. These tests run against SQLite for speed and isolation;
the models carry dialect variants so the same definitions apply to both. Where a
constraint is PostgreSQL-specific, the test says so.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.database.models import (
    AssessmentRecord,
    Base,
    DependencyRecord,
    DeviceRecord,
    EvidenceRecord,
    NetworkLinkRecord,
    ScanRecord,
)


@pytest.fixture
def session() -> Session:
    engine = create_engine("sqlite://", future=True)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as s:
        yield s


@pytest.fixture
def scan(session: Session) -> ScanRecord:
    rec = ScanRecord(
        scan_id=uuid4(),
        status="completed",
        scan_type="source_code",
        target="examples/repositories/python",
        knowledge_base_version="1.0.0",
        risk_model_version="1.0.0",
    )
    session.add(rec)
    session.commit()
    return rec


def _evidence(scan: ScanRecord, **kwargs) -> EvidenceRecord:
    defaults = {
        "evidence_id": uuid4(),
        "scan_id": scan.scan_id,
        "source_type": "source_code",
        "locator": "auth/token.py:45",
        "file_path": "auth/token.py",
        "line": 45,
        "language": "python",
        "algorithm": "RSA",
        "key_size": 2048,
        "usage": "signature",
        "detection_method": "ast",
        "raw_evidence": "rsa.generate_private_key(...)",
        "confidence": 0.95,
        "rule_id": "PY-AST-RSA-KEYGEN-001",
    }
    defaults.update(kwargs)
    return EvidenceRecord(**defaults)


def _assessment(evidence: EvidenceRecord, **kwargs) -> AssessmentRecord:
    defaults = {
        "assessment_id": uuid4(),
        "evidence_id": evidence.evidence_id,
        "schema_version": "1.0",
        "knowledge_base_version": "1.0.0",
        "risk_model_version": "1.0.0",
        "resolved_algorithm": "rsa",
        "algorithm_family": "asymmetric",
        "quantum_classification": "QUANTUM_VULNERABLE",
        "quantum_rationale": "Shor's algorithm factors integers in polynomial time.",
        "risk_score": 89,
        "risk_level": "CRITICAL",
        "requires_review": False,
    }
    defaults.update(kwargs)
    return AssessmentRecord(**defaults)


class TestSchemaShape:
    def test_all_expected_tables_exist(self, session: Session) -> None:
        names = set(inspect(session.get_bind()).get_table_names())
        assert {
            "scans",
            "evidence",
            "crypto_assessments",
            "dependencies",
            "devices",
            "network_links",
            "knowledge_versions",
            "risk_model_versions",
        } <= names

    def test_evidence_and_assessment_are_separate_tables(self) -> None:
        """Invariant 2. A single merged table would make re-evaluation impossible."""
        assert EvidenceRecord.__tablename__ != AssessmentRecord.__tablename__

    def test_evidence_table_has_no_interpretation_columns(self) -> None:
        """Invariant 7: interpretation must have no storage on the observation table."""
        columns = set(EvidenceRecord.__table__.columns.keys())
        forbidden = {
            "risk_score",
            "risk_level",
            "quantum_classification",
            "severity",
            "recommendation",
            "resolved_algorithm",
        }
        assert not (forbidden & columns), f"found interpretation columns: {forbidden & columns}"

    def test_evidence_has_no_updated_at(self) -> None:
        """Invariant 1: an updatable evidence row would break the audit trail."""
        assert "updated_at" not in EvidenceRecord.__table__.columns

    def test_assessment_versions_are_not_nullable(self) -> None:
        """Invariant 8 made structural: an assessment cannot omit its versions."""
        cols = AssessmentRecord.__table__.columns
        assert cols["knowledge_base_version"].nullable is False
        assert cols["risk_model_version"].nullable is False

    def test_dependency_keeps_status_fields_separate(self) -> None:
        """Brief section 17: outdated is not the same as vulnerable."""
        cols = set(DependencyRecord.__table__.columns.keys())
        assert {
            "dependency_status",
            "crypto_relevance",
            "known_vulnerability",
            "quantum_relevance",
        } <= cols


class TestEvidenceAssessmentRelationship:
    def test_one_evidence_many_assessments(
        self, session: Session, scan: ScanRecord
    ) -> None:
        """The shape that makes invariant 6 possible."""
        ev = _evidence(scan)
        session.add(ev)
        session.commit()

        session.add(_assessment(ev, knowledge_base_version="1.0.0", risk_score=89))
        session.add(
            _assessment(
                ev,
                knowledge_base_version="1.1.0",
                risk_score=42,
                risk_level="MEDIUM",
                is_current=True,
            )
        )
        session.commit()

        rows = session.scalars(
            select(AssessmentRecord).where(
                AssessmentRecord.evidence_id == ev.evidence_id
            )
        ).all()
        assert len(rows) == 2
        assert {r.knowledge_base_version for r in rows} == {"1.0.0", "1.1.0"}

    def test_reassessment_does_not_modify_evidence(
        self, session: Session, scan: ScanRecord
    ) -> None:
        """Invariant 1, at the persistence layer."""
        ev = _evidence(scan)
        session.add(ev)
        session.commit()
        original = {
            c.name: getattr(ev, c.name) for c in EvidenceRecord.__table__.columns
        }

        session.add(_assessment(ev, knowledge_base_version="1.0.0"))
        session.commit()
        session.add(
            _assessment(ev, knowledge_base_version="1.1.0", risk_score=10, risk_level="LOW")
        )
        session.commit()

        session.refresh(ev)
        after = {c.name: getattr(ev, c.name) for c in EvidenceRecord.__table__.columns}
        assert after == original

    def test_duplicate_version_pair_rejected(
        self, session: Session, scan: ScanRecord
    ) -> None:
        """Re-evaluating twice under the same versions must not duplicate rows;
        that is what makes re-evaluation idempotent."""
        ev = _evidence(scan)
        session.add(ev)
        session.commit()

        session.add(_assessment(ev))
        session.commit()

        session.add(_assessment(ev))  # same (evidence, kb, risk model)
        with pytest.raises(IntegrityError):
            session.commit()

    def test_different_kb_version_is_allowed(
        self, session: Session, scan: ScanRecord
    ) -> None:
        ev = _evidence(scan)
        session.add(ev)
        session.commit()
        session.add(_assessment(ev, knowledge_base_version="1.0.0"))
        session.commit()
        session.add(_assessment(ev, knowledge_base_version="1.1.0"))
        session.commit()  # must not raise
        assert (
            len(
                session.scalars(
                    select(AssessmentRecord).where(
                        AssessmentRecord.evidence_id == ev.evidence_id
                    )
                ).all()
            )
            == 2
        )


class TestConstraints:
    def test_risk_score_bounds_enforced(
        self, session: Session, scan: ScanRecord
    ) -> None:
        ev = _evidence(scan)
        session.add(ev)
        session.commit()
        session.add(_assessment(ev, risk_score=150))
        with pytest.raises(IntegrityError):
            session.commit()

    def test_unknown_classification_requires_review_at_db_level(
        self, session: Session, scan: ScanRecord
    ) -> None:
        """Invariant 9, enforced by the database as well as the model, so that a
        direct SQL write cannot bypass it."""
        ev = _evidence(scan)
        session.add(ev)
        session.commit()
        session.add(
            _assessment(
                ev,
                quantum_classification="UNKNOWN",
                quantum_rationale=None,
                requires_review=False,
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()

    def test_unknown_with_review_is_accepted(
        self, session: Session, scan: ScanRecord
    ) -> None:
        ev = _evidence(scan)
        session.add(ev)
        session.commit()
        session.add(
            _assessment(
                ev,
                quantum_classification="UNKNOWN",
                quantum_rationale=None,
                requires_review=True,
                review_reasons=["knowledge base could not resolve the token"],
            )
        )
        session.commit()  # must not raise

    def test_confidence_bounds_enforced(
        self, session: Session, scan: ScanRecord
    ) -> None:
        session.add(_evidence(scan, confidence=2.0))
        with pytest.raises(IntegrityError):
            session.commit()

    def test_null_key_size_is_allowed(self, session: Session, scan: ScanRecord) -> None:
        """Invariant 9: undetermined key size is a legitimate stored value."""
        session.add(_evidence(scan, key_size=None))
        session.commit()

    def test_zero_key_size_is_rejected(self, session: Session, scan: ScanRecord) -> None:
        session.add(_evidence(scan, key_size=0))
        with pytest.raises(IntegrityError):
            session.commit()


class TestSimulationFlags:
    def test_devices_default_to_simulated(self, session: Session) -> None:
        """Phase 1 has no real device I/O, so the safe default is 'simulated'."""
        dev = DeviceRecord(name="ESP32 demo", device_type="mcu")
        session.add(dev)
        session.commit()
        assert dev.is_simulated is True

    def test_network_links_default_to_simulated(self, session: Session) -> None:
        link = NetworkLinkRecord(
            source_node="sensor-01", destination_node="gateway", protocol="MQTT"
        )
        session.add(link)
        session.commit()
        assert link.is_simulated is True


class TestCascades:
    def test_deleting_scan_removes_its_evidence_and_assessments(
        self, session: Session, scan: ScanRecord
    ) -> None:
        session.execute(__import__("sqlalchemy").text("PRAGMA foreign_keys=ON"))
        ev = _evidence(scan)
        session.add(ev)
        session.commit()
        session.add(_assessment(ev))
        session.commit()

        session.delete(scan)
        session.commit()

        assert session.scalars(select(EvidenceRecord)).all() == []
        assert session.scalars(select(AssessmentRecord)).all() == []


class TestRoundTrip:
    def test_evidence_json_fields_round_trip(
        self, session: Session, scan: ScanRecord
    ) -> None:
        ev = _evidence(scan, extra={"cipher_suite": "TLS_AES_256_GCM_SHA384"})
        session.add(ev)
        session.commit()
        session.expunge_all()
        loaded = session.get(EvidenceRecord, ev.evidence_id)
        assert loaded is not None
        assert loaded.extra == {"cipher_suite": "TLS_AES_256_GCM_SHA384"}

    def test_assessment_factor_breakdown_round_trips(
        self, session: Session, scan: ScanRecord
    ) -> None:
        """The breakdown must survive persistence, or a stored score becomes
        unexplainable after the fact."""
        ev = _evidence(scan)
        session.add(ev)
        session.commit()
        factors = [
            {
                "factor_id": "quantum_classification",
                "label": "Quantum exposure",
                "weight": 0.3,
                "raw_score": 100.0,
                "contribution": 30.0,
                "rationale": "broken by Shor",
                "was_defaulted": False,
            }
        ]
        session.add(_assessment(ev, risk_factors=factors))
        session.commit()
        session.expunge_all()
        loaded = session.scalars(select(AssessmentRecord)).one()
        assert loaded.risk_factors == factors

    def test_scan_records_versions_in_force(self, session: Session) -> None:
        rec = ScanRecord(
            status="completed",
            scan_type="full",
            target="repo",
            knowledge_base_version="1.0.0",
            risk_model_version="1.0.0",
            runs=[{"scanner_name": "python_ast", "status": "completed"}],
            completed_at=datetime.now(UTC),
        )
        session.add(rec)
        session.commit()
        session.expunge_all()
        loaded = session.get(ScanRecord, rec.scan_id)
        assert loaded is not None
        assert loaded.knowledge_base_version == "1.0.0"
        assert loaded.runs[0]["scanner_name"] == "python_ast"
