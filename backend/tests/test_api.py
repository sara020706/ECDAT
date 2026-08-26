"""API shell tests.

Stage 1 exposes health, capabilities and the read-only knowledge endpoints. Scan and
CBOM endpoints arrive in later stages; ``/capabilities`` is tested here because it is
how a client learns what is real versus simulated, and a wrong answer there would be
a capability misrepresentation rather than a cosmetic bug.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(create_app())


class TestHealth:
    def test_health_reports_knowledge_base_version(self, client: TestClient) -> None:
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] == "healthy"
        assert body["knowledge_base_version"] == "1.0.0"
        assert body["risk_model_version"] == "1.0.0"
        assert body["knowledge_base_contents"]["algorithms"] > 0

    def test_root_points_at_api(self, client: TestClient) -> None:
        r = client.get("/")
        assert r.status_code == 200
        assert r.json()["api"] == "/api/v1"


class TestCapabilities:
    def test_declares_phase_and_simulated_features(self, client: TestClient) -> None:
        r = client.get("/api/v1/capabilities")
        assert r.status_code == 200
        body = r.json()
        assert body["phase"] == 1
        simulated = body["simulated_in_phase_1"]
        assert "Simulated" in simulated["firmware"]
        assert "SIMULATED" in simulated["network"]
        assert "MOCK" in simulated["hardware"]

    def test_does_not_claim_unimplemented_scanners(self, client: TestClient) -> None:
        """Stage 1 has no scanners; claiming otherwise would misrepresent the build."""
        impl = client.get("/api/v1/capabilities").json()["implemented"]
        assert impl["knowledge_base"] is True
        assert impl["risk_model"] is True
        # Stage 3 shipped the dependency and firmware scanners plus a minimal CBOM
        # builder. What remains unimplemented stays honestly false.
        assert impl["source_code_scanner"] is True
        assert impl["dependency_scanner"] is True
        assert impl["firmware_scanner"] is True
        assert impl["cbom_generation"] is True
        assert impl["hardware_scanner"] is False
        assert impl["cbom_export"] is False
        assert impl["cbom_re_evaluation"] is False

    def test_reports_supported_dependency_ecosystems(self, client: TestClient) -> None:
        body = client.get("/api/v1/capabilities").json()
        assert set(body["dependency_ecosystems"]) == {"npm", "pypi", "maven"}

    def test_reports_supported_source_languages(self, client: TestClient) -> None:
        body = client.get("/api/v1/capabilities").json()
        assert set(body["source_languages"]) == {
            "python",
            "java",
            "javascript",
            "typescript",
        }

    def test_disclaims_binary_reverse_engineering(self, client: TestClient) -> None:
        not_impl = client.get("/api/v1/capabilities").json()["not_implemented"]
        joined = " ".join(not_impl).lower()
        assert "reverse engineering" in joined
        assert "mqtt" in joined


class TestKnowledgeVersion:
    def test_version_endpoint(self, client: TestClient) -> None:
        r = client.get("/api/v1/knowledge/version")
        assert r.status_code == 200
        body = r.json()
        assert body["knowledge_base_version"] == "1.0.0"
        assert body["risk_model_version"] == "1.0.0"
        assert body["schema_version"] == "1.0"


class TestKnowledgeAlgorithms:
    def test_lists_algorithms_with_rationale_and_references(
        self, client: TestClient
    ) -> None:
        body = client.get("/api/v1/knowledge/algorithms").json()
        assert body["count"] > 0
        for algo in body["algorithms"]:
            if algo["quantum_classification"] == "UNKNOWN":
                continue
            assert algo["quantum_rationale"], f"{algo['id']} lacks a rationale"
            assert algo["references"], f"{algo['id']} lacks references"

    def test_filter_by_classification(self, client: TestClient) -> None:
        body = client.get(
            "/api/v1/knowledge/algorithms",
            params={"quantum_classification": "PQC_NATIVE"},
        ).json()
        assert body["count"] >= 3
        ids = {a["id"] for a in body["algorithms"]}
        assert {"ml-kem", "ml-dsa", "slh-dsa"} <= ids

    def test_filter_by_family(self, client: TestClient) -> None:
        body = client.get(
            "/api/v1/knowledge/algorithms", params={"family": "hash"}
        ).json()
        assert body["count"] > 0
        assert all(a["family"] == "hash" for a in body["algorithms"])

    def test_single_algorithm_lookup(self, client: TestClient) -> None:
        body = client.get("/api/v1/knowledge/algorithms/rsa").json()
        assert body["algorithm"]["id"] == "rsa"
        assert body["algorithm"]["quantum_classification"] == "QUANTUM_VULNERABLE"

    def test_unknown_algorithm_is_404_not_a_guess(self, client: TestClient) -> None:
        r = client.get("/api/v1/knowledge/algorithms/wobblecrypt")
        assert r.status_code == 404


class TestKnowledgePqcMappings:
    def test_lists_mappings(self, client: TestClient) -> None:
        body = client.get("/api/v1/knowledge/pqc-mappings").json()
        assert body["count"] > 0

    def test_role_filter_prevents_category_errors(self, client: TestClient) -> None:
        """An RSA *signature* must not be offered a KEM as its target."""
        body = client.get(
            "/api/v1/knowledge/pqc-mappings",
            params={"from_algorithm": "rsa", "role": "signature"},
        ).json()
        assert body["count"] > 0
        targets = {t for m in body["mappings"] for t in m["target_algorithms"]}
        assert targets <= {"ml-dsa", "slh-dsa"}

    def test_key_establishment_role_yields_kem(self, client: TestClient) -> None:
        body = client.get(
            "/api/v1/knowledge/pqc-mappings",
            params={"from_algorithm": "ecdh", "role": "key_establishment"},
        ).json()
        targets = {t for m in body["mappings"] for t in m["target_algorithms"]}
        assert targets == {"ml-kem"}


class TestKnowledgeRiskModel:
    def test_exposes_weights_thresholds_and_limitations(
        self, client: TestClient
    ) -> None:
        """A score that cannot be traced to published weights is not explainable,
        and the limitations are part of the honest answer."""
        model = client.get("/api/v1/knowledge/risk-model").json()["risk_model"]
        assert model["risk_model_version"] == "1.0.0"
        assert model["factors"]
        assert model["thresholds"]
        assert model["assumptions"]
        assert model["limitations"]

    def test_weights_sum_to_one(self, client: TestClient) -> None:
        model = client.get("/api/v1/knowledge/risk-model").json()["risk_model"]
        total = sum(f["weight"] for f in model["factors"])
        assert abs(total - 1.0) < 1e-6

    def test_quantum_exposure_gate_is_published(self, client: TestClient) -> None:
        model = client.get("/api/v1/knowledge/risk-model").json()["risk_model"]
        gate = model["quantum_exposure_gate"]
        assert gate is not None
        multipliers = {
            m["quantum_classification"]: m["multiplier"] for m in gate["multipliers"]
        }
        assert multipliers["PQC_NATIVE"] == 0.0
        assert multipliers["QUANTUM_VULNERABLE"] == 1.0


class TestKnowledgeOtherDatasets:
    def test_protocols(self, client: TestClient) -> None:
        body = client.get("/api/v1/knowledge/protocols").json()
        assert body["count"] > 0

    def test_libraries_filterable_by_ecosystem(self, client: TestClient) -> None:
        body = client.get(
            "/api/v1/knowledge/libraries", params={"ecosystem": "pypi"}
        ).json()
        assert body["count"] > 0
        assert all(lib["ecosystem"] == "pypi" for lib in body["libraries"])

    def test_hardware_carries_simulation_notice(self, client: TestClient) -> None:
        body = client.get("/api/v1/knowledge/hardware").json()
        assert "no physical device communication" in body["notice"].lower()


class TestOpenApi:
    def test_schema_is_generated(self, client: TestClient) -> None:
        r = client.get("/openapi.json")
        assert r.status_code == 200
        assert "/api/v1/health" in r.json()["paths"]
