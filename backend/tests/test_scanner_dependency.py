"""Dependency scanner tests.

The central assertion, repeated from several angles: **a manifest declares that a library
is present, not that an algorithm is used.** Every dependency finding must carry
``algorithm = None``. Promoting the knowledge base's ``provides_algorithms`` into an
observed algorithm would fabricate evidence and double-count against source findings.
"""

from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

import pytest

from app.models.enums import DetectionMethod, SourceType
from app.scanner import ScanContext
from app.scanner.dependency import DependencyScanner
from app.scanner.dependency.mapping import MAVEN, NPM, PYPI, PackageMapper
from app.scanner.dependency.maven import parse_gradle, parse_pom
from app.scanner.dependency.npm import parse_package_json, parse_package_lock
from app.scanner.dependency.pypi import (
    parse_poetry_lock,
    parse_pyproject,
    parse_requirements,
)

CORPUS = Path(__file__).resolve().parents[2] / "examples" / "dependencies"


@pytest.fixture
def scanner(kb) -> DependencyScanner:
    return DependencyScanner(kb)


@pytest.fixture
def ctx(tmp_path: Path) -> ScanContext:
    return ScanContext(scan_id=uuid4(), root_path=tmp_path)


def scan_manifest(scanner, tmp_path: Path, filename: str, content: str):
    """Write one manifest and scan the directory containing it."""
    (tmp_path / filename).write_text(content, encoding="utf-8")
    return scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))


def libs(outcome) -> set[str]:
    return {e.library for e in outcome.evidence if e.library}


def find(outcome, library: str):
    for e in outcome.evidence:
        if e.library == library:
            return e
    return None


# =============================================================================
# The core invariant
# =============================================================================
class TestManifestDeclaresPresenceNotUsage:
    def test_no_dependency_finding_claims_an_algorithm(
        self, scanner, tmp_path: Path
    ) -> None:
        """A manifest cannot establish that an algorithm is used."""
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "package.json",
            json.dumps(
                {
                    "dependencies": {
                        "jsonwebtoken": "^9.0.2",
                        "crypto-js": "4.2.0",
                        "jose": "5.2.0",
                    }
                }
            ),
        )
        assert outcome.evidence
        for e in outcome.evidence:
            assert e.algorithm is None, (
                f"{e.library} claimed algorithm {e.algorithm!r} from a manifest; a "
                "declaration establishes availability, not usage"
            )
            assert e.hash_algorithm is None
            assert e.key_size is None
            assert e.curve is None
            assert e.usage is None

    def test_kb_capability_is_recorded_as_capability(
        self, scanner, tmp_path: Path
    ) -> None:
        """Capability metadata is preserved, explicitly labelled as capability."""
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "package.json",
            json.dumps({"dependencies": {"jsonwebtoken": "9.0.2"}}),
        )
        e = find(outcome, "jsonwebtoken")
        assert e is not None
        assert e.algorithm is None
        caps = e.extra.get("kb_capability_algorithms")
        assert caps and "rsa" in caps, "the KB's provides_algorithms must be preserved"
        assert e.extra.get("resolved_library_id") == "js-jsonwebtoken"

    def test_evidence_shape(self, scanner, tmp_path: Path) -> None:
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "requirements.txt",
            "cryptography==42.0.5\n",
        )
        e = find(outcome, "cryptography")
        assert e is not None
        assert e.source_type is SourceType.DEPENDENCY
        assert e.detection_method is DetectionMethod.MANIFEST
        assert e.file_path == "requirements.txt"
        assert e.library_version == "==42.0.5"
        assert e.rule_id.startswith("DEP-PYPI-")
        assert 0.0 < e.confidence <= 1.0


# =============================================================================
# Unknown packages: reviewable, never guessed
# =============================================================================
class TestUnknownPackages:
    @pytest.mark.parametrize(
        "package",
        [
            "fast-sha256",
            "my-custom-crypto",
            "rsa-utils",
            "quantum-safe-crypto",
            "sha256-tools",
            "aes-helper",
        ],
    )
    def test_crypto_sounding_names_are_not_evidence(
        self, scanner, tmp_path: Path, package: str
    ) -> None:
        """A package name is not evidence of anything cryptographic.

        This is the dependency-scanner analogue of the Stage 2 ``logger.createHash``
        defect: a name that looks cryptographic is not a cryptographic finding.
        """
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "package.json",
            json.dumps({"dependencies": {package: "1.0.0"}}),
        )
        e = find(outcome, package)
        assert e is not None, "the dependency is still inventoried"
        assert e.extra["crypto_relevance"] == "unknown"
        assert e.extra["requires_review"] is True
        assert e.extra.get("resolved_library_id") is None
        assert e.extra.get("kb_capability_algorithms") is None

    def test_review_reason_is_explicit(self, scanner, tmp_path: Path) -> None:
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "package.json",
            json.dumps({"dependencies": {"mystery": "1.0"}}),
        )
        e = find(outcome, "mystery")
        assert e is not None
        reason = e.extra.get("review_reason")
        assert reason and "no entry in knowledge base" in reason

    def test_known_package_does_not_require_review(self, scanner, tmp_path: Path) -> None:
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "package.json",
            json.dumps({"dependencies": {"jose": "5.2.0"}}),
        )
        e = find(outcome, "jose")
        assert e is not None
        assert not e.extra.get("requires_review")


# =============================================================================
# Four independent fields
# =============================================================================
class TestFieldIndependence:
    def test_outdated_is_not_crypto_relevant(self, scanner, tmp_path: Path) -> None:
        """An unpinned or old package is not thereby cryptographically anything."""
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "package.json",
            json.dumps({"dependencies": {"lodash": "^1.0.0"}}),
        )
        e = find(outcome, "lodash")
        assert e is not None
        assert e.extra["dependency_status"] == "unpinned"
        assert e.extra["crypto_relevance"] == "unknown"

    def test_crypto_relevant_is_not_a_vulnerability(
        self, scanner, tmp_path: Path
    ) -> None:
        """A crypto library is inventory, not a finding of vulnerability."""
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "requirements.txt",
            "cryptography==42.0.5\n",
        )
        e = find(outcome, "cryptography")
        assert e is not None
        assert e.extra["crypto_relevance"] == "provides_crypto"
        assert (
            "known_vulnerability" not in e.extra
        ), "no CVE feed exists in this build; vulnerability data must not be invented"

    def test_crypto_adjacent_is_distinguished(self, scanner, tmp_path: Path) -> None:
        """`requests` delegates TLS to OpenSSL; it implements no cryptography."""
        outcome = scan_manifest(
            scanner, tmp_path, "requirements.txt", "requests>=2.31.0\n"
        )
        e = find(outcome, "requests")
        assert e is not None
        assert e.extra["crypto_relevance"] == "crypto_adjacent"

    def test_status_never_claims_outdated_without_grounds(
        self, scanner, tmp_path: Path
    ) -> None:
        """No registry is queried, so `outdated` is not assertable and must not appear."""
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "requirements.txt",
            "cryptography==1.0.0\npyjwt==0.1.0\n",
        )
        statuses = {e.extra["dependency_status"] for e in outcome.evidence}
        assert "outdated" not in statuses


# =============================================================================
# npm
# =============================================================================
class TestNpm:
    def test_all_dependency_sections(self) -> None:
        deps = parse_package_json(
            json.dumps(
                {
                    "dependencies": {"a": "1.0.0"},
                    "devDependencies": {"b": "2.0.0"},
                    "peerDependencies": {"c": "3.0.0"},
                    "optionalDependencies": {"d": "4.0.0"},
                }
            ).encode(),
            "package.json",
        )
        assert {d.name for d in deps} == {"a", "b", "c", "d"}
        types = {d.name: d.dependency_type for d in deps}
        assert types == {
            "a": "runtime",
            "b": "development",
            "c": "peer",
            "d": "optional",
        }

    def test_bundled_dependencies_array_form(self) -> None:
        deps = parse_package_json(
            json.dumps({"bundledDependencies": ["x", "y"]}).encode(), "package.json"
        )
        assert {d.name for d in deps} == {"x", "y"}

    @pytest.mark.parametrize(
        ("spec", "pinned"),
        [
            ("1.2.3", True),
            ("^1.2.3", False),
            ("~1.2.3", False),
            (">=1.0.0", False),
            ("*", False),
            ("1.x", False),
            ("", False),
        ],
    )
    def test_pinning_detection(self, spec: str, pinned: bool) -> None:
        deps = parse_package_json(
            json.dumps({"dependencies": {"p": spec}}).encode(), "package.json"
        )
        assert deps[0].is_pinned is pinned

    def test_lockfile_v3_directness_uses_root_entry(self) -> None:
        """npm hoists transitives to depth 1, so depth alone is not directness.

        Regression: reading depth alone reported `jws` -- a transitive of
        `jsonwebtoken` -- as a direct dependency.
        """
        lock = {
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"jsonwebtoken": "^9.0.0"}},
                "node_modules/jsonwebtoken": {"version": "9.0.2"},
                "node_modules/jws": {"version": "3.2.2"},
                "node_modules/jsonwebtoken/node_modules/semver": {"version": "7.5.4"},
            },
        }
        deps = {d.name: d for d in parse_package_lock(json.dumps(lock).encode(), "lock")}
        assert deps["jsonwebtoken"].is_direct is True
        assert deps["jws"].is_direct is False, "a hoisted transitive is not direct"
        assert deps["semver"].is_direct is False

    def test_lockfile_without_root_entry_declines_to_guess(self) -> None:
        """Without a root entry, directness is not determinable."""
        lock = {
            "lockfileVersion": 3,
            "packages": {"node_modules/x": {"version": "1.0.0"}},
        }
        deps = parse_package_lock(json.dumps(lock).encode(), "lock")
        assert deps[0].is_direct is None

    def test_lockfile_v1_nested_tree(self) -> None:
        """v1 nests properly, so depth *is* reliable there."""
        lock = {
            "dependencies": {
                "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}
            }
        }
        deps = {d.name: d for d in parse_package_lock(json.dumps(lock).encode(), "lock")}
        assert deps["a"].is_direct is True
        assert deps["b"].is_direct is False

    def test_resolved_version_is_pinned(self) -> None:
        lock = {
            "lockfileVersion": 3,
            "packages": {"": {}, "node_modules/x": {"version": "1.2.3"}},
        }
        deps = parse_package_lock(json.dumps(lock).encode(), "lock")
        assert deps[0].is_pinned is True
        assert deps[0].resolved_version == "1.2.3"

    def test_malformed_json_returns_nothing(self) -> None:
        assert parse_package_json(b"{not json", "package.json") == []
        assert parse_package_lock(b"[]", "lock") == []


# =============================================================================
# pypi
# =============================================================================
class TestPypi:
    def test_requirements_basic(self) -> None:
        deps = parse_requirements(
            b"cryptography==42.0.5\npyjwt>=2.8\nrequests\n", "requirements.txt"
        )
        assert {d.name for d in deps} == {"cryptography", "pyjwt", "requests"}

    def test_requirements_ignores_directives(self) -> None:
        """Directives are not packages, and following `-r` could escape the scan root."""
        deps = parse_requirements(
            b"-r other.txt\n--index-url https://x\n-e .\n"
            b"--find-links ./wheels\nhttps://example.com/p.tar.gz\n"
            b"git+https://github.com/x/y\n# a comment\n\nreal-package==1.0\n",
            "requirements.txt",
        )
        assert [d.name for d in deps] == ["real-package"]

    def test_requirements_line_continuation(self) -> None:
        deps = parse_requirements(b"uvicorn[standard] \\\n    ==0.34.0\n", "r.txt")
        assert len(deps) == 1
        assert deps[0].name == "uvicorn"
        assert deps[0].extras == ("standard",)

    def test_requirements_environment_marker(self) -> None:
        deps = parse_requirements(b'pywin32==306 ; sys_platform == "win32"\n', "r.txt")
        assert deps[0].marker is not None
        assert "win32" in deps[0].marker

    def test_inline_comment_stripped(self) -> None:
        deps = parse_requirements(b"cryptography==42.0.5  # pinned\n", "r.txt")
        assert deps[0].version_specifier == "==42.0.5"

    @pytest.mark.parametrize(
        ("spec", "pinned"),
        [
            ("==1.0.0", True),
            ("===1.0.0", True),
            (">=1.0.0", False),
            ("~=1.0", False),
            ("!=1.0", False),
            (None, False),
        ],
    )
    def test_pinning(self, spec: str | None, pinned: bool) -> None:
        line = f"pkg{spec}\n" if spec else "pkg\n"
        deps = parse_requirements(line.encode(), "r.txt")
        assert deps[0].is_pinned is pinned

    def test_pyproject_pep621(self) -> None:
        toml = b"""
[project]
name = "x"
dependencies = ["cryptography>=42.0", "pyjwt==2.8.0"]

[project.optional-dependencies]
ssh = ["paramiko>=3.4"]
"""
        deps = {d.name: d for d in parse_pyproject(toml, "pyproject.toml")}
        assert set(deps) == {"cryptography", "pyjwt", "paramiko"}
        assert deps["paramiko"].dependency_type == "optional"

    def test_pyproject_poetry(self) -> None:
        toml = b"""
[tool.poetry.dependencies]
python = "^3.11"
cryptography = "^42.0"
pyjwt = {version = "^2.8", optional = true}

[tool.poetry.group.dev.dependencies]
pytest = "^8.0"
"""
        deps = {d.name: d for d in parse_pyproject(toml, "pyproject.toml")}
        assert "python" not in deps, "the interpreter constraint is not a dependency"
        assert set(deps) == {"cryptography", "pyjwt", "pytest"}
        assert deps["pytest"].dependency_type == "development"

    def test_poetry_lock(self) -> None:
        lock = b"""
[[package]]
name = "cryptography"
version = "42.0.5"
category = "main"

[[package]]
name = "pytest"
version = "8.3.4"
category = "dev"
"""
        deps = {d.name: d for d in parse_poetry_lock(lock, "poetry.lock")}
        assert deps["cryptography"].resolved_version == "42.0.5"
        assert deps["cryptography"].is_pinned is True
        assert deps["pytest"].dependency_type == "development"

    def test_pep503_name_normalisation(self, kb) -> None:
        """PyPI treats `-`, `_` and `.` as equivalent and is case-insensitive."""
        mapper = PackageMapper(kb)
        for spelling in ("PyJWT", "pyjwt", "py_jwt", "Py-JWT"):
            resolution = mapper.resolve(spelling, PYPI)
            assert resolution.resolved, f"{spelling} should resolve to the PyJWT record"
            assert resolution.library_id == "py-pyjwt"

    def test_malformed_toml_returns_nothing(self) -> None:
        assert parse_pyproject(b"not [ valid toml", "pyproject.toml") == []
        assert parse_poetry_lock(b"!!!", "poetry.lock") == []


# =============================================================================
# maven / gradle
# =============================================================================
class TestMaven:
    POM = b"""<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <properties><bc.version>1.77</bc.version></properties>
  <dependencies>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>${bc.version}</version>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.10.2</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>unresolved</artifactId>
      <version>${missing.property}</version>
    </dependency>
  </dependencies>
</project>
"""

    def test_pom_parsing(self) -> None:
        deps = {d.artifact_id: d for d in parse_pom(self.POM, "pom.xml")}
        assert set(deps) == {"bcprov-jdk18on", "junit-jupiter", "unresolved"}

    def test_property_substitution(self) -> None:
        deps = {d.artifact_id: d for d in parse_pom(self.POM, "pom.xml")}
        assert deps["bcprov-jdk18on"].version == "1.77"
        assert deps["bcprov-jdk18on"].is_pinned is True

    def test_unresolved_property_is_not_pinned(self) -> None:
        deps = {d.artifact_id: d for d in parse_pom(self.POM, "pom.xml")}
        assert deps["unresolved"].version == "${missing.property}"
        assert deps["unresolved"].is_pinned is False

    def test_scope_recorded(self) -> None:
        deps = {d.artifact_id: d for d in parse_pom(self.POM, "pom.xml")}
        assert deps["junit-jupiter"].scope == "test"
        assert deps["junit-jupiter"].dependency_type == "test"

    def test_coordinate(self) -> None:
        deps = {d.artifact_id: d for d in parse_pom(self.POM, "pom.xml")}
        assert deps["bcprov-jdk18on"].coordinate == "org.bouncycastle:bcprov-jdk18on"

    def test_xxe_is_not_expanded(self) -> None:
        """defusedxml must refuse an external entity, not fetch it.

        A plain XML parser here would read a local file or make a network request on
        behalf of a crafted repository.
        """
        malicious = (
            b'<?xml version="1.0"?>\n'
            b'<!DOCTYPE p [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
            b"<project><dependencies><dependency>"
            b"<artifactId>&xxe;</artifactId></dependency></dependencies></project>"
        )
        # Either it refuses outright (empty result) or it does not substitute the
        # entity. What must never happen is the file contents appearing in a finding.
        deps = parse_pom(malicious, "pom.xml")
        for d in deps:
            assert "root:" not in (d.artifact_id or "")

    def test_billion_laughs_is_refused(self) -> None:
        bomb = (
            b'<?xml version="1.0"?>\n'
            b"<!DOCTYPE lolz [<!ENTITY lol 'lol'>"
            b"<!ENTITY lol2 '&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;'>"
            b"<!ENTITY lol3 '&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;'>]>\n"
            b"<project><dependencies><dependency>"
            b"<artifactId>&lol3;</artifactId></dependency></dependencies></project>"
        )
        # Must return quickly without expanding. The assertion is that it completes.
        parse_pom(bomb, "pom.xml")

    def test_malformed_xml_returns_nothing(self) -> None:
        assert parse_pom(b"<project><unclosed>", "pom.xml") == []


class TestGradle:
    GRADLE = b"""
plugins { id 'java' }
def bcVersion = '1.77'
dependencies {
    implementation 'org.bouncycastle:bcprov-jdk18on:1.77'
    implementation "io.jsonwebtoken:jjwt-api:0.12.5"
    runtimeOnly 'io.jsonwebtoken:jjwt-impl:0.12.5'
    testImplementation 'org.junit.jupiter:junit-jupiter:5.10.2'
    implementation group: 'org.apache.commons', name: 'commons-codec', version: '1.16.1'
    implementation "org.bouncycastle:bcpkix-jdk18on:$bcVersion"
    // implementation 'commented:out:1.0'
}
"""

    def test_string_notation(self) -> None:
        deps = {d.artifact_id for d in parse_gradle(self.GRADLE, "build.gradle")}
        assert {"bcprov-jdk18on", "jjwt-api", "jjwt-impl", "junit-jupiter"} <= deps

    def test_map_notation(self) -> None:
        deps = {d.artifact_id: d for d in parse_gradle(self.GRADLE, "build.gradle")}
        assert "commons-codec" in deps
        assert deps["commons-codec"].version == "1.16.1"

    def test_commented_declaration_is_not_detected(self) -> None:
        deps = {d.artifact_id for d in parse_gradle(self.GRADLE, "build.gradle")}
        assert "out" not in deps

    def test_block_comment_is_not_detected(self) -> None:
        script = (
            b"/* implementation 'org.bouncycastle:bcprov-jdk18on:1.77' */\n"
            b"dependencies { implementation 'real:artifact:1.0' }\n"
        )
        deps = {d.artifact_id for d in parse_gradle(script, "build.gradle")}
        assert deps == {"artifact"}

    def test_variable_version_is_not_pinned(self) -> None:
        """Gradle `$var` cannot be resolved without executing the script."""
        deps = {d.artifact_id: d for d in parse_gradle(self.GRADLE, "build.gradle")}
        assert deps["bcpkix-jdk18on"].version == "$bcVersion"
        assert deps["bcpkix-jdk18on"].is_pinned is False

    def test_configuration_mapped_to_type(self) -> None:
        deps = {d.artifact_id: d for d in parse_gradle(self.GRADLE, "build.gradle")}
        assert deps["junit-jupiter"].dependency_type == "test"
        assert deps["jjwt-impl"].dependency_type == "runtime"

    def test_gradle_confidence_is_lower_than_pom(self, scanner, tmp_path: Path) -> None:
        """A Gradle script is a program matched textually, so it is less certain."""
        (tmp_path / "build.gradle").write_bytes(self.GRADLE)
        (tmp_path / "pom.xml").write_bytes(TestMaven.POM)
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        gradle = [e for e in outcome.evidence if "gradle" in e.rule_id.lower()]
        pom = [e for e in outcome.evidence if "POM" in e.rule_id]
        assert gradle and pom
        assert max(e.confidence for e in gradle) < min(e.confidence for e in pom)


# =============================================================================
# Scanner plumbing
# =============================================================================
class TestScannerPlumbing:
    def test_requirements_variants_are_found(self, scanner, tmp_path: Path) -> None:
        (tmp_path / "requirements.txt").write_text("cryptography==42.0.5\n")
        (tmp_path / "requirements-dev.txt").write_text("pytest==8.3.4\n")
        (tmp_path / "requirements.prod.txt").write_text("pyjwt==2.8.0\n")
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert libs(outcome) == {"cryptography", "pytest", "pyjwt"}

    def test_unrelated_json_is_not_a_manifest(self, scanner, tmp_path: Path) -> None:
        (tmp_path / "tsconfig.json").write_text('{"compilerOptions": {}}')
        (tmp_path / "data.json").write_text('{"dependencies": {"fake": "1.0"}}')
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence == []

    def test_unparseable_manifest_is_recorded_as_a_skip(
        self, scanner, tmp_path: Path
    ) -> None:
        """A manifest that cannot be parsed is a coverage gap and must be visible."""
        (tmp_path / "package.json").write_text("{ this is not json")
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence == []
        assert any("unparseable" in k for k in outcome.skip_reasons)

    def test_empty_manifest_is_not_a_skip(self, scanner, tmp_path: Path) -> None:
        """An empty file declares no dependencies; that is not a failure."""
        (tmp_path / "requirements.txt").write_text("")
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence == []
        assert not any("unparseable" in k for k in outcome.skip_reasons)

    def test_duplicate_declaration_keeps_both_constraints(
        self, scanner, tmp_path: Path
    ) -> None:
        """Two declarations of one package are two declarations.

        This test previously asserted they reconcile to one finding. They did -- but the
        merge kept one version and silently dropped the other, so a declared constraint
        vanished from the evidence, and the surviving row inherited the discarded
        declaration's extras as if they were its own. Reporting both is what the manifest
        actually says.
        """
        (tmp_path / "requirements.txt").write_text(
            "cryptography==42.0.5\ncryptography>=42.0\n"
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        crypto = [e for e in outcome.evidence if e.library == "cryptography"]
        assert len(crypto) == 2
        assert {e.library_version for e in crypto} == {"==42.0.5", ">=42.0"}

    def test_a_declaration_never_inherits_another_declarations_marker(
        self, scanner, tmp_path: Path
    ) -> None:
        """Regression: the pinned declaration was reported as Windows-only.

        ``cryptography==41.0.0`` merged with ``cryptography[ssh]>=3.0 ; sys_platform ==
        "win32"`` and inherited both the ``ssh`` extra and the platform marker, stating
        two attributes the pinned declaration does not have.
        """
        (tmp_path / "requirements.txt").write_text(
            'cryptography==41.0.0\ncryptography[ssh]>=3.0 ; sys_platform == "win32"\n'
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        pinned = [e for e in outcome.evidence if e.library_version == "==41.0.0"]
        assert len(pinned) == 1
        assert pinned[0].extra.get("environment_marker") is None
        assert pinned[0].extra.get("extras") is None

    def test_two_maven_coordinates_sharing_an_artifact_id_stay_separate(
        self, scanner, tmp_path: Path
    ) -> None:
        """Regression: a declared dependency vanished from the inventory.

        ``groupId:artifactId`` is the Maven identity. Keying on the artifactId alone
        collapsed two different artifacts into one and dropped the other entirely.
        """
        (tmp_path / "pom.xml").write_text(
            "<project><dependencies>"
            "<dependency><groupId>org.bouncycastle</groupId>"
            "<artifactId>bcprov-jdk18on</artifactId><version>1.77</version></dependency>"
            "<dependency><groupId>com.acme.notcrypto</groupId>"
            "<artifactId>bcprov-jdk18on</artifactId><version>0.0.1</version>"
            "<scope>test</scope></dependency>"
            "</dependencies></project>",
            encoding="utf-8",
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert len(outcome.evidence) == 2
        assert {e.library_version for e in outcome.evidence} == {"1.77", "0.0.1"}

    def test_an_unrelated_group_id_does_not_resolve_to_a_crypto_library(
        self, scanner, tmp_path: Path
    ) -> None:
        """Regression: anyone publishing ``bcprov-jdk18on`` was reported as Bouncy Castle.

        An artifactId is not an identity in Maven. When the knowledge base records a
        coordinate for an artifact and the declared groupId differs, the honest answer is
        unresolved -- not the KB's record for a different publisher's library.
        """
        (tmp_path / "pom.xml").write_text(
            "<project><dependencies><dependency>"
            "<groupId>com.totally.unrelated</groupId>"
            "<artifactId>bcprov-jdk18on</artifactId><version>0.0.1</version>"
            "</dependency></dependencies></project>",
            encoding="utf-8",
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert len(outcome.evidence) == 1
        assert outcome.evidence[0].extra.get("resolved_library_id") is None
        assert outcome.evidence[0].extra["crypto_relevance"] == "unknown"
        assert outcome.evidence[0].extra["requires_review"] is True

    def test_the_real_bouncy_castle_coordinate_still_resolves(
        self, scanner, tmp_path: Path
    ) -> None:
        """The groupId check must not break the legitimate case."""
        (tmp_path / "pom.xml").write_text(
            "<project><dependencies><dependency>"
            "<groupId>org.bouncycastle</groupId>"
            "<artifactId>bcprov-jdk18on</artifactId><version>1.77</version>"
            "</dependency></dependencies></project>",
            encoding="utf-8",
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence[0].extra["resolved_library_id"] == "java-bouncycastle"

    def test_a_group_the_kb_records_for_another_artifact_still_resolves(
        self, scanner, tmp_path: Path
    ) -> None:
        """The check only fires when the KB records a coordinate for *this* artifact.

        ``bcprov-jdk15on`` is listed bare in the KB, so there is no recorded group to
        contradict and the match stands.
        """
        (tmp_path / "build.gradle").write_text(
            "dependencies {\n"
            "    implementation 'org.bouncycastle:bcprov-jdk15on:1.77'\n"
            "}\n",
            encoding="utf-8",
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence[0].extra["resolved_library_id"] == "java-bouncycastle"

    def test_one_package_in_two_npm_sections_stays_separate(
        self, scanner, tmp_path: Path
    ) -> None:
        """A dependency and a devDependency are two facts about two build contexts."""
        (tmp_path / "package.json").write_text(
            json.dumps(
                {
                    "dependencies": {"jsonwebtoken": "^9.0.2"},
                    "devDependencies": {"jsonwebtoken": "8.5.1"},
                }
            ),
            encoding="utf-8",
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        jwt = [e for e in outcome.evidence if e.library == "jsonwebtoken"]
        assert len(jwt) == 2
        assert {e.library_version for e in jwt} == {"^9.0.2", "8.5.1"}

    def test_same_package_in_two_manifests_stays_separate(
        self, scanner, tmp_path: Path
    ) -> None:
        """Two manifests declaring one package are two facts about two files."""
        (tmp_path / "requirements.txt").write_text("cryptography==42.0.5\n")
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname="x"\ndependencies=["cryptography>=42.0"]\n'
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        crypto = [e for e in outcome.evidence if e.library == "cryptography"]
        assert len(crypto) == 2
        assert {e.file_path for e in crypto} == {"requirements.txt", "pyproject.toml"}

    def test_excluded_directories_are_skipped(self, scanner, tmp_path: Path) -> None:
        vendored = tmp_path / "node_modules" / "pkg"
        vendored.mkdir(parents=True)
        (vendored / "package.json").write_text(
            json.dumps({"dependencies": {"jose": "5.0.0"}})
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence == []

    def test_scanner_carries_no_language_scope(self, scanner) -> None:
        """Manifests are found regardless of which source languages were requested."""
        assert scanner.supported_languages == ()

    def test_component_and_scan_id_propagate(self, scanner, tmp_path: Path) -> None:
        (tmp_path / "requirements.txt").write_text("cryptography==42.0.5\n")
        scan_id = uuid4()
        outcome = scanner.scan(
            ScanContext(scan_id=scan_id, root_path=tmp_path, component="svc")
        )
        assert outcome.evidence[0].scan_id == scan_id
        assert outcome.evidence[0].component == "svc"


class TestMapping:
    def test_ecosystem_isolation(self, kb) -> None:
        """`crypto` is a Node builtin; it must not resolve as a PyPI package."""
        mapper = PackageMapper(kb)
        assert mapper.resolve("crypto", NPM).resolved
        assert not mapper.resolve("crypto", PYPI).resolved

    def test_maven_artifact_id_lookup(self, kb) -> None:
        mapper = PackageMapper(kb)
        resolution = mapper.resolve("bcprov-jdk18on", MAVEN)
        assert resolution.resolved
        assert resolution.library_id == "java-bouncycastle"
        assert resolution.pqc_support is True

    def test_unresolved_reports_unknown_not_a_guess(self, kb) -> None:
        mapper = PackageMapper(kb)
        resolution = mapper.resolve("totally-made-up-package", NPM)
        assert not resolution.resolved
        assert resolution.crypto_relevance.value == "unknown"
        assert resolution.capability_algorithms == ()
        assert resolution.pqc_support is None

    def test_pqc_support_tristate(self, kb) -> None:
        """None (not established) is genuinely different from False (unsupported)."""
        mapper = PackageMapper(kb)
        assert mapper.resolve("bcprov-jdk18on", MAVEN).pqc_support is True
        assert mapper.resolve("crypto-js", NPM).pqc_support is False
        assert mapper.resolve("cryptography", PYPI).pqc_support is None

    def test_crypto_adjacent_is_not_crypto_relevant(self, kb) -> None:
        """A library delegating TLS to OpenSSL implements no cryptography itself."""
        mapper = PackageMapper(kb)
        assert not mapper.resolve("requests", PYPI).is_crypto_relevant

    def test_provides_and_uses_are_crypto_relevant(self, kb) -> None:
        mapper = PackageMapper(kb)
        assert mapper.resolve("cryptography", PYPI).is_crypto_relevant
        assert mapper.resolve("jsonwebtoken", NPM).is_crypto_relevant


@pytest.mark.skipif(not CORPUS.is_dir(), reason="dependency corpus not present")
class TestCorpus:
    def test_all_three_ecosystems_produce_evidence(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        ecosystems = {e.extra.get("ecosystem") for e in outcome.evidence}
        assert {"npm", "pypi", "maven"} <= ecosystems

    def test_no_corpus_finding_claims_an_algorithm(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        assert [e for e in outcome.evidence if e.algorithm is not None] == []

    def test_crypto_sounding_unmapped_names_require_review(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        by_lib = {e.library: e for e in outcome.evidence}
        for name in ("fast-sha256", "my-custom-crypto", "rsa-utils", "rsa-toolkit"):
            if name in by_lib:
                assert by_lib[name].extra["requires_review"] is True, name

    def test_every_finding_has_provenance(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        for e in outcome.evidence:
            assert e.file_path
            assert e.library
            assert e.rule_id
            assert e.extra.get("ecosystem")
            assert e.extra.get("crypto_relevance")
            assert e.extra.get("knowledge_base_version")


class TestHostileManifestDoesNotAbortTheScan:
    """Regression: Stage 3 defect 10.

    A pathologically long package name produced a ``locator`` and ``library`` past the
    evidence model's 256-character bound. The ``ValidationError`` escaped ``scan()`` and
    destroyed the whole run -- every other manifest's findings were lost along with it.
    Untrusted manifest text must be bounded, and a finding the model rejects must be
    recorded as an error rather than propagated.
    """

    def test_overlong_package_name_is_truncated_not_fatal(
        self, scanner, tmp_path: Path
    ) -> None:
        outcome = scan_manifest(
            scanner, tmp_path, "requirements.txt", "a" * 10_000 + "==1.0\n"
        )
        assert len(outcome.evidence) == 1
        assert len(outcome.evidence[0].library or "") <= 256
        assert len(outcome.evidence[0].locator) <= 256

    def test_truncation_is_visible_rather_than_silent(
        self, scanner, tmp_path: Path
    ) -> None:
        outcome = scan_manifest(
            scanner, tmp_path, "requirements.txt", "b" * 500 + "==1.0\n"
        )
        assert (outcome.evidence[0].library or "").endswith("...")

    def test_a_hostile_manifest_does_not_suppress_a_healthy_one(
        self, scanner, tmp_path: Path
    ) -> None:
        (tmp_path / "requirements.txt").write_text(
            "c" * 10_000 + "==1.0\n", encoding="utf-8"
        )
        (tmp_path / "package.json").write_text(
            json.dumps({"dependencies": {"jose": "5.2.0"}}), encoding="utf-8"
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert "jose" in {e.library for e in outcome.evidence}

    def test_overlong_version_specifier_is_bounded(self, scanner, tmp_path: Path) -> None:
        outcome = scan_manifest(
            scanner,
            tmp_path,
            "package.json",
            json.dumps({"dependencies": {"jose": "1." + "0" * 5_000}}),
        )
        assert len(outcome.evidence[0].library_version or "") <= 256

    def test_truncated_finding_still_claims_no_algorithm(
        self, scanner, tmp_path: Path
    ) -> None:
        outcome = scan_manifest(
            scanner, tmp_path, "requirements.txt", "d" * 10_000 + "==1.0\n"
        )
        assert outcome.evidence[0].algorithm is None
