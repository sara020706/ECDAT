"""Targeted adversarial probes over the Stage 3 scanners.

Hostile and edge-case inputs, run against the real scanners. Each check states what the
correct behaviour is, so a failure is unambiguous.
"""

import json
import struct
import sys
import tempfile
import time as _t
from pathlib import Path
from uuid import uuid4

ROOT = Path(r"c:\Users\e parthasarathy\Music\ECDAT")
sys.path.insert(0, str(ROOT / "backend"))

from app.knowledge import load_knowledge_base  # noqa: E402
from app.scanner import ScanContext  # noqa: E402
from app.scanner.dependency import DependencyScanner  # noqa: E402
from app.scanner.firmware import FirmwareScanner  # noqa: E402

kb = load_knowledge_base(ROOT / "knowledge")
dep = DependencyScanner(kb)
fw = FirmwareScanner(kb)

results: list[tuple[bool, str, str]] = []


def check(ok: bool, label: str, detail: str = "") -> None:
    results.append((ok, label, detail))


def scan_dep(files: dict[str, str | bytes]):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for name, content in files.items():
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                p.write_bytes(content)
            else:
                p.write_text(content, encoding="utf-8")
        return dep.scan(ScanContext(scan_id=uuid4(), root_path=root))


def scan_fw(files: dict[str, bytes]):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for name, content in files.items():
            (root / name).write_bytes(content)
        return fw.scan(ScanContext(scan_id=uuid4(), root_path=root))


print("=" * 78)
print("STAGE 3 ADVERSARIAL PROBES")
print("=" * 78)

# ---------------------------------------------------------------- DEPENDENCY
print("\n--- dependency scanner ---")

# 1. Huge manifest: must complete, must not hang.
big = {"dependencies": {f"pkg-{i}": "1.0.0" for i in range(5000)}}
o = scan_dep({"package.json": json.dumps(big)})
check(len(o.evidence) == 5000, "5000-package manifest parsed", f"{len(o.evidence)} rows")
check(
    all(e.algorithm is None for e in o.evidence),
    "no algorithm claimed across 5000 rows",
)

# 2. Deeply nested lockfile v1: must not recurse without bound.
node: dict = {"version": "1.0.0"}
cur = node
for _ in range(300):
    cur["dependencies"] = {"deep": {"version": "1.0.0"}}
    cur = cur["dependencies"]["deep"]
try:
    o = scan_dep({"package-lock.json": json.dumps({"dependencies": {"root": node}})})
    check(True, "300-deep lockfile handled without crashing", f"{len(o.evidence)} rows")
except RecursionError:
    check(False, "300-deep lockfile handled", "RecursionError")

# 3. Nulls and wrong types where strings are expected.
o = scan_dep(
    {"package.json": json.dumps({"dependencies": {"a": None, "b": 42, "c": {"x": 1}}})}
)
check(len(o.evidence) == 3, "non-string specifiers tolerated", f"{len(o.evidence)} rows")
check(
    all(e.library_version is None for e in o.evidence),
    "non-string specifier is not recorded as a version",
)

# 4. package.json that is a JSON array, not an object.
o = scan_dep({"package.json": "[1,2,3]"})
check(o.evidence == [], "JSON array package.json yields nothing")

# 5. XXE through pom.xml -- must not read the file.
xxe = (
    '<?xml version="1.0"?>\n'
    '<!DOCTYPE p [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
    "<project><dependencies><dependency>"
    "<groupId>g</groupId><artifactId>&xxe;</artifactId><version>1</version>"
    "</dependency></dependencies></project>"
)
o = scan_dep({"pom.xml": xxe})
leaked = any("root:" in (e.library or "") for e in o.evidence)
check(not leaked, "XXE entity not expanded into a finding")

# 6. Billion laughs -- must return promptly.
bomb = (
    '<?xml version="1.0"?>\n'
    "<!DOCTYPE lolz [<!ENTITY lol 'lol'>"
    + "".join(
        f"<!ENTITY lol{i} '"
        + "".join(f"&lol{i - 1};" for _ in range(10))
        + "'>"
        for i in range(1, 8)
    )
    + "]>\n<project><dependencies><dependency><artifactId>&lol7;</artifactId>"
    "</dependency></dependencies></project>"
)
t0 = _t.monotonic()
scan_dep({"pom.xml": bomb})
elapsed = _t.monotonic() - t0
check(elapsed < 5.0, "billion-laughs returns promptly", f"{elapsed:.2f}s")

# 7. Scoped npm package names must survive intact.
o = scan_dep(
    {"package.json": json.dumps({"dependencies": {"@scope/pkg": "1.0.0"}})}
)
check(
    any(e.library == "@scope/pkg" for e in o.evidence),
    "scoped npm name preserved",
    str([e.library for e in o.evidence]),
)

# 8. A KB package under the WRONG ecosystem must not resolve.
o = scan_dep({"requirements.txt": "crypto==1.0.0\n"})
resolved = [e for e in o.evidence if e.extra.get("resolved_library_id")]
check(
    not resolved,
    "npm 'crypto' does not resolve as a PyPI package",
    str([e.extra.get("resolved_library_id") for e in o.evidence]),
)

# 9. Pathological requirements line.
o = scan_dep({"requirements.txt": "a" * 10000 + "==1.0\n"})
check(True, "10k-character requirement line handled", f"{len(o.evidence)} rows")

# 10. Manifest in an excluded directory.
o = scan_dep({"node_modules/x/package.json": json.dumps({"dependencies": {"jose": "5"}})})
check(o.evidence == [], "manifest under node_modules is skipped")

# 11. UTF-8 BOM and CRLF in requirements.
o = scan_dep({"requirements.txt": "\ufeffcryptography==42.0.5\r\npyjwt==2.8.0\r\n"})
check(
    len(o.evidence) >= 1,
    "BOM + CRLF requirements parsed",
    str([e.library for e in o.evidence]),
)

# 12. Gradle Kotlin DSL.
kts = 'dependencies {\n    implementation("org.bouncycastle:bcprov-jdk18on:1.77")\n}\n'
o = scan_dep({"build.gradle.kts": kts})
check(
    any(e.library == "bcprov-jdk18on" for e in o.evidence),
    "Gradle Kotlin DSL parsed",
    str([e.library for e in o.evidence]),
)

# ------------------------------------------------------------------ FIRMWARE
print("\n--- firmware scanner ---")

AES_SBOX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")

# 13. A pattern repeated 10000 times must be capped.
o = scan_fw({"repeat.bin": AES_SBOX * 10000})
check(len(o.evidence) <= 20, "repeated pattern capped", f"{len(o.evidence)} findings")

# 14. Large image must complete.
t0 = _t.monotonic()
o = scan_fw({"big.bin": (b"\x00" * 100 + AES_SBOX) * 5000})
elapsed = _t.monotonic() - t0
check(elapsed < 30.0, "1.6 MB image scanned promptly", f"{elapsed:.2f}s")

# 15. Sparse Intel HEX that would expand hugely must be refused, not allocated.
lines = []
for base in (0x0000, 0xF000):
    rec = bytes([2, 0, 0, 4]) + struct.pack(">H", base)
    lines.append(":" + (rec + bytes([(-sum(rec)) & 0xFF])).hex().upper())
    rec = bytes([1, 0, 0, 0]) + b"\xaa"
    lines.append(":" + (rec + bytes([(-sum(rec)) & 0xFF])).hex().upper())
lines.append(":00000001FF")
t0 = _t.monotonic()
o = scan_fw({"sparse.hex": ("\n".join(lines) + "\n").encode()})
elapsed = _t.monotonic() - t0
check(elapsed < 10.0, "sparse Intel HEX handled without huge allocation", f"{elapsed:.2f}s")

# 16. Offsets must never be negative or absurd.
o = scan_fw({"fw.bin": b"\xff" * 500 + AES_SBOX})
bad = [
    e
    for e in o.evidence
    if not isinstance(e.extra.get("offset_decimal"), int)
    or e.extra["offset_decimal"] < 0
]
check(not bad, "all offsets are non-negative integers")

# 17. Null bytes and control characters must not reach raw_evidence.
o = scan_fw({"fw.bin": b"\x00\x01\x1b[31m" + AES_SBOX + b"\x00\x07"})
dirty = [e for e in o.evidence if "\x00" in e.raw_evidence or "\x1b" in e.raw_evidence]
check(not dirty, "control characters stripped from raw_evidence")

# 18. A .json that is not mock evidence must be ignored.
o = scan_fw({"config.json": json.dumps({"algorithm": "RSA"}).encode()})
check(o.evidence == [], "non-mock .json ignored")

# 19. Mock evidence with a hostile confidence.
o = scan_fw(
    {
        "d.mockfw.json": json.dumps(
            {"evidence": [{"algorithm": "AES", "confidence": "not a number"}]}
        ).encode()
    }
)
check(
    all(0.0 < e.confidence <= 1.0 for e in o.evidence),
    "hostile mock confidence clamped",
    str([e.confidence for e in o.evidence]),
)

# 20. UTF-16 encoded algorithm name.
o = scan_fw({"fw.bin": b"\x00" * 8 + "AES-256-GCM".encode("utf-16-le") + b"\x00" * 8})
check(
    all(e.confidence <= 0.55 for e in o.evidence),
    "UTF-16 text stays at or below the string ceiling",
    f"{len(o.evidence)} findings",
)

# 21. Every firmware finding must carry the Phase 1 notice.
o = scan_fw({"fw.bin": b"\x00" * 32 + AES_SBOX + b"\x00" * 32})
check(
    all("Phase 1" in str(e.extra.get("notice", "")) for e in o.evidence),
    "Phase 1 notice on every finding",
)

# 22. An ELF must be detected by magic, not extension.
elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 0x28) + AES_SBOX
o = scan_fw({"payload.bin": elf})
check(
    all(e.extra.get("container_format") == "elf" for e in o.evidence),
    "ELF detected by magic in a .bin file",
    str({e.extra.get("container_format") for e in o.evidence}),
)

# 23. Empty and 1-byte images.
o = scan_fw({"a.bin": b"", "b.bin": b"\x00"})
check(o.evidence == [], "empty and 1-byte images yield nothing")

# ------------------------------------------------------------------- report
print()
print("=" * 78)
failed = [r for r in results if not r[0]]
for ok, label, detail in results:
    print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f"  ({detail})" if detail else ""))
print("=" * 78)
print(f"{len(results) - len(failed)}/{len(results)} probes passed")
sys.exit(1 if failed else 0)
