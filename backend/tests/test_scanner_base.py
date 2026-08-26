"""Scanner base machinery: registry, file walking, limits and coverage reporting.

These are the parts that make a scan *safe* and *honest* rather than the parts that
find cryptography. They matter for the same reason: a scanner that silently skips
files reports a clean repository, and repository content is untrusted input.
"""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest

from app.models.enums import ScanStatus
from app.scanner import (
    ScanContext,
    ScanLimits,
    ScannerRegistry,
    ScanOutcome,
    SourceCodeScanner,
    build_default_registry,
)
from app.scanner.base import BaseScanner


class _StubScanner(BaseScanner):
    name = "stub"
    supported_languages = ("python",)

    def scan(self, ctx: ScanContext) -> ScanOutcome:
        return ScanOutcome()


class _OtherStub(BaseScanner):
    name = "other"

    def scan(self, ctx: ScanContext) -> ScanOutcome:
        return ScanOutcome()


class TestRegistry:
    def test_register_and_get(self) -> None:
        registry = ScannerRegistry()
        scanner = _StubScanner()
        registry.register(scanner)
        assert registry.get("stub") is scanner
        assert registry.get("missing") is None

    def test_duplicate_registration_rejected(self) -> None:
        """Silently replacing a scanner would make scan composition unpredictable."""
        registry = ScannerRegistry()
        registry.register(_StubScanner())
        with pytest.raises(ValueError, match="already registered"):
            registry.register(_StubScanner())

    def test_names_are_sorted(self) -> None:
        registry = ScannerRegistry()
        registry.register(_StubScanner())
        registry.register(_OtherStub())
        assert registry.names() == ("other", "stub")

    def test_all_returns_instances(self) -> None:
        registry = ScannerRegistry()
        registry.register(_StubScanner())
        assert len(registry.all()) == 1

    def test_for_language_filters(self) -> None:
        registry = ScannerRegistry()
        registry.register(_StubScanner())   # python only
        registry.register(_OtherStub())     # no language scope
        python_scanners = {s.name for s in registry.for_language("python")}
        java_scanners = {s.name for s in registry.for_language("java")}
        assert python_scanners == {"stub", "other"}
        # An unscoped scanner applies to every language; a scoped one does not.
        assert java_scanners == {"other"}

    def test_default_registry_contains_source_scanner(self) -> None:
        registry = build_default_registry()
        assert "source_code" in registry.names()
        assert isinstance(registry.get("source_code"), SourceCodeScanner)


class TestScanOutcome:
    def test_note_skip_accumulates_reasons(self) -> None:
        outcome = ScanOutcome()
        outcome.note_skip("too_large")
        outcome.note_skip("too_large")
        outcome.note_skip("binary")
        assert outcome.files_skipped == 3
        assert outcome.skip_reasons == {"too_large": 2, "binary": 1}

    def test_merge_combines_counts_and_reasons(self) -> None:
        a = ScanOutcome(files_examined=2)
        a.note_skip("x")
        b = ScanOutcome(files_examined=3)
        b.note_skip("x")
        b.note_skip("y")
        b.errors.append("boom")
        a.merge(b)
        assert a.files_examined == 5
        assert a.skip_reasons == {"x": 2, "y": 1}
        assert a.errors == ["boom"]

    def test_clean_run_reports_completed(self) -> None:
        run = ScanOutcome(files_examined=4).to_run("source_code", 12)
        assert run.status is ScanStatus.COMPLETED
        assert run.duration_ms == 12

    def test_run_with_errors_reports_partial(self) -> None:
        """Partial coverage must never be presented as a completed scan."""
        outcome = ScanOutcome(files_examined=4)
        outcome.errors.append("java analysis failed for A.java")
        run = outcome.to_run("source_code", 5)
        assert run.status is ScanStatus.PARTIAL
        assert run.error is not None

    def test_run_error_is_bounded(self) -> None:
        outcome = ScanOutcome()
        for i in range(20):
            outcome.errors.append(f"error {i}")
        run = outcome.to_run("source_code", 1)
        assert run.error is not None
        assert run.error.count(";") <= 4  # at most five joined messages


class TestFileWalking:
    @pytest.fixture
    def scanner(self) -> SourceCodeScanner:
        return SourceCodeScanner()

    def test_missing_root_is_reported_not_raised(
        self, scanner: SourceCodeScanner, tmp_path: Path
    ) -> None:
        ctx = ScanContext(scan_id=uuid4(), root_path=tmp_path / "nope")
        outcome = scanner.scan(ctx)
        assert outcome.evidence == []
        assert any("not a directory" in e for e in outcome.errors)

    def test_max_files_limit_is_enforced_and_counted(
        self, scanner: SourceCodeScanner, tmp_path: Path
    ) -> None:
        for i in range(6):
            (tmp_path / f"m{i}.py").write_text("import hashlib\nhashlib.md5(b'')\n")
        ctx = ScanContext(
            scan_id=uuid4(), root_path=tmp_path, limits=ScanLimits(max_files=2)
        )
        outcome = scanner.scan(ctx)
        assert outcome.files_examined == 2
        assert outcome.skip_reasons.get("max_files_reached") == 4

    def test_total_bytes_limit(
        self, scanner: SourceCodeScanner, tmp_path: Path
    ) -> None:
        body = "import hashlib\nhashlib.md5(b'')\n" + "# pad\n" * 200
        for i in range(4):
            (tmp_path / f"m{i}.py").write_text(body)
        ctx = ScanContext(
            scan_id=uuid4(),
            root_path=tmp_path,
            limits=ScanLimits(max_total_bytes=len(body) + 10),
        )
        outcome = scanner.scan(ctx)
        assert outcome.skip_reasons.get("max_total_bytes_reached", 0) >= 1

    def test_nested_directories_are_walked(
        self, scanner: SourceCodeScanner, tmp_path: Path
    ) -> None:
        deep = tmp_path / "a" / "b" / "c"
        deep.mkdir(parents=True)
        (deep / "m.py").write_text("import hashlib\nhashlib.sha256(b'')\n")
        ctx = ScanContext(scan_id=uuid4(), root_path=tmp_path)
        outcome = scanner.scan(ctx)
        assert len(outcome.evidence) == 1
        assert outcome.evidence[0].file_path == "a/b/c/m.py"
        assert outcome.evidence[0].locator.startswith("a/b/c/m.py:")

    def test_locator_is_repository_relative(
        self, scanner: SourceCodeScanner, tmp_path: Path
    ) -> None:
        """Absolute paths would leak the host filesystem layout into evidence."""
        (tmp_path / "m.py").write_text("import hashlib\nhashlib.sha256(b'')\n")
        ctx = ScanContext(scan_id=uuid4(), root_path=tmp_path)
        outcome = scanner.scan(ctx)
        assert outcome.evidence[0].locator == "m.py:2"
        assert str(tmp_path) not in outcome.evidence[0].locator

    def test_unreadable_extensions_are_ignored(
        self, scanner: SourceCodeScanner, tmp_path: Path
    ) -> None:
        (tmp_path / "notes.txt").write_text("RSA and MD5 everywhere")
        (tmp_path / "config.yaml").write_text("algorithm: SHA256withRSA")
        ctx = ScanContext(scan_id=uuid4(), root_path=tmp_path)
        outcome = scanner.scan(ctx)
        assert outcome.evidence == []
        assert outcome.files_examined == 0

    @pytest.mark.parametrize(
        "excluded", ["node_modules", "__pycache__", ".git", "dist", "target", ".venv"]
    )
    def test_excluded_directories(
        self, scanner: SourceCodeScanner, tmp_path: Path, excluded: str
    ) -> None:
        d = tmp_path / excluded
        d.mkdir()
        (d / "m.py").write_text("import hashlib\nhashlib.md5(b'')\n")
        ctx = ScanContext(scan_id=uuid4(), root_path=tmp_path)
        outcome = scanner.scan(ctx)
        assert outcome.evidence == []

    def test_component_is_propagated_to_evidence(
        self, scanner: SourceCodeScanner, tmp_path: Path
    ) -> None:
        (tmp_path / "m.py").write_text("import hashlib\nhashlib.sha256(b'')\n")
        ctx = ScanContext(
            scan_id=uuid4(), root_path=tmp_path, component="auth-service"
        )
        outcome = scanner.scan(ctx)
        assert outcome.evidence[0].component == "auth-service"

    def test_scan_id_is_propagated(
        self, scanner: SourceCodeScanner, tmp_path: Path
    ) -> None:
        (tmp_path / "m.py").write_text("import hashlib\nhashlib.sha256(b'')\n")
        scan_id = uuid4()
        ctx = ScanContext(scan_id=scan_id, root_path=tmp_path)
        outcome = scanner.scan(ctx)
        assert outcome.evidence[0].scan_id == scan_id


class TestScanContext:
    def test_empty_languages_means_all(self) -> None:
        ctx = ScanContext(scan_id=uuid4(), root_path=Path("."))
        assert ctx.wants_language("python")
        assert ctx.wants_language("java")

    def test_explicit_languages_filter(self) -> None:
        ctx = ScanContext(
            scan_id=uuid4(), root_path=Path("."), languages=("python",)
        )
        assert ctx.wants_language("python")
        assert not ctx.wants_language("java")

    def test_default_limits_are_present(self) -> None:
        ctx = ScanContext(scan_id=uuid4(), root_path=Path("."))
        assert ctx.limits.max_file_bytes > 0
        assert ctx.limits.max_files > 0
        assert "node_modules" in ctx.limits.excluded_dirs


class TestSymlinkSafety:
    def test_symlinks_are_skipped(self, tmp_path: Path) -> None:
        """A symlink could point outside the repository, letting a crafted repo make
        ECDAT read arbitrary host files."""
        real = tmp_path / "real"
        real.mkdir()
        (real / "secret.py").write_text("import hashlib\nhashlib.md5(b'')\n")
        root = tmp_path / "root"
        root.mkdir()
        try:
            (root / "link.py").symlink_to(real / "secret.py")
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation not permitted on this host")

        scanner = SourceCodeScanner()
        ctx = ScanContext(scan_id=uuid4(), root_path=root)
        outcome = scanner.scan(ctx)
        assert outcome.evidence == []
        assert outcome.skip_reasons.get("symlink") == 1


class TestErrorPaths:
    """Failure handling on untrusted input.

    A scanner processing arbitrary repository content will meet unreadable files,
    permission errors and paths that escape the root. Each must be recorded and
    skipped, never raised -- an exception here loses every finding in the repository.
    """

    @pytest.fixture
    def scanner(self) -> SourceCodeScanner:
        return SourceCodeScanner()

    def test_unreadable_file_is_skipped_and_counted(
        self, scanner: SourceCodeScanner, tmp_path: Path, monkeypatch
    ) -> None:
        (tmp_path / "m.py").write_text("import hashlib\nhashlib.md5(b'')\n")

        original = Path.read_bytes

        def fail(self: Path, *args, **kwargs):
            if self.name == "m.py":
                raise PermissionError("denied")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", fail)
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence == []
        assert outcome.skip_reasons.get("read_failed") == 1

    def test_stat_failure_is_skipped_and_counted(
        self, scanner: SourceCodeScanner, tmp_path: Path, monkeypatch
    ) -> None:
        (tmp_path / "m.py").write_text("import hashlib\nhashlib.md5(b'')\n")

        original = Path.stat

        def fail(self: Path, *args, **kwargs):
            if self.name == "m.py":
                raise OSError("stat failed")
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "stat", fail)
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.skip_reasons.get("stat_failed") == 1

    def test_parse_crash_is_recorded_not_raised(
        self, scanner: SourceCodeScanner, tmp_path: Path, monkeypatch
    ) -> None:
        """A parser crash on hostile input must not abort the scan."""
        (tmp_path / "m.py").write_text("import hashlib\nhashlib.md5(b'')\n")

        from app.scanner.source.python_rules import PythonAnalyzer

        monkeypatch.setattr(
            PythonAnalyzer,
            "parse",
            lambda self, src: (_ for _ in ()).throw(RuntimeError("parser exploded")),
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence == []
        assert outcome.skip_reasons.get("parse_failed") == 1

    def test_rule_exception_is_recorded_not_raised(
        self, scanner: SourceCodeScanner, tmp_path: Path, monkeypatch
    ) -> None:
        (tmp_path / "m.py").write_text("import hashlib\nhashlib.md5(b'')\n")

        from app.scanner.source.python_rules import PythonAnalyzer

        def boom(self, root, src, imports):
            raise RuntimeError("rule exploded")

        monkeypatch.setattr(PythonAnalyzer, "find_crypto", boom)
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence == []
        assert any("analysis failed" in e for e in outcome.errors)

    def test_heavily_broken_syntax_is_skipped(
        self, scanner: SourceCodeScanner, tmp_path: Path
    ) -> None:
        """A tree mostly made of ERROR nodes means the grammar did not fit.

        Reporting findings from such a tree would be unreliable, so the file is
        skipped and counted rather than half-analysed.
        """
        (tmp_path / "broken.java").write_text("this is not java at all ((( ]]] $$$\n" * 5)
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence == []

    def test_locator_falls_back_to_filename_outside_root(self) -> None:
        """A path that cannot be made relative still yields a usable locator."""
        loc = SourceCodeScanner.relative_locator(
            Path("/a/b"), Path("/completely/elsewhere/m.py"), 7
        )
        assert loc.endswith("m.py:7")

    def test_locator_without_line(self) -> None:
        loc = SourceCodeScanner.relative_locator(Path("/a"), Path("/a/m.py"))
        assert loc == "m.py"


class TestBinaryDetectionEdgeCases:
    def test_invalid_utf8_is_rejected(self) -> None:
        from app.scanner.languages import looks_like_text

        assert not looks_like_text(b"\xff\xfe\xfd\xfc invalid utf-8 \xff\xfe")

    def test_truncated_multibyte_at_boundary_is_accepted(self) -> None:
        """Truncating mid-character at a sample boundary is an artefact of
        sampling, not evidence of a binary file."""
        from app.scanner.languages import looks_like_text

        text = ("const x = 'café';\n" * 500).encode("utf-8")
        assert looks_like_text(text, sample=len(text) - 1)

    def test_empty_bytes_are_text(self) -> None:
        from app.scanner.languages import looks_like_text

        assert looks_like_text(b"")


class TestExtensionsFor:
    def test_empty_selection_returns_all(self) -> None:
        from app.scanner.languages import EXTENSION_MAP, extensions_for

        assert set(extensions_for(())) == set(EXTENSION_MAP)
        assert set(extensions_for(None)) == set(EXTENSION_MAP)

    def test_single_language(self) -> None:
        from app.scanner.languages import extensions_for

        assert set(extensions_for(("python",))) == {".py", ".pyi"}

    def test_case_insensitive(self) -> None:
        from app.scanner.languages import extensions_for

        assert set(extensions_for(("PYTHON",))) == {".py", ".pyi"}

    def test_typescript_includes_tsx(self) -> None:
        from app.scanner.languages import extensions_for

        assert ".tsx" in extensions_for(("typescript",))
