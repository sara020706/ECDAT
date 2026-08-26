# ECDAT scanner validation corpus

A **labelled, deterministic** corpus used to measure source-scanner precision and
recall. Every file is hand-written for this purpose; nothing here is copied from a real
project, so the expected findings are known exactly.

## Layout

```
python/      java/      javascript/      typescript/
```

Each language directory contains:

| File | Purpose |
|---|---|
| `vulnerable_*` | Clearly quantum-vulnerable or deprecated primitives: RSA, ECDSA, ECDH, DH, MD5, SHA-1, DES, 3DES |
| `resilient_*` | Comparatively resilient: AES-256, SHA-256/384/512, SHA-3 |
| `pqc_*` | Post-quantum: ML-KEM, ML-DSA, SLH-DSA |
| `composite_*` | Composite algorithm tokens: `SHA256withRSA`, `AES/GCM/NoPadding`, `RS256`, `aes-256-gcm` |
| `false_positive_*` | Algorithm names in comments, docstrings, variable names, string constants, documentation and unrelated identifiers — **no** cryptographic API usage |
| `ambiguous_*` | Real crypto usage where a property is genuinely undeterminable (key size from config, algorithm from a variable) |

## Why the false-positive files matter

The corpus is only meaningful because it contains code that *mentions* cryptography
without *using* it. A scanner that reports findings in `false_positive_*.py` is broken,
regardless of how well it performs elsewhere. These files are what make a precision
figure honest.

## Ground truth

`expected.json` in each language directory records the expected findings per file. The
test suite compares scanner output against it, so precision and recall are measured
rather than asserted.

## Constraint

This corpus is the **deterministic validation suite**. It is the only input allowed to
influence scanner rules. A real repository may be scanned as a secondary demonstration,
but must not inform rule design — otherwise measured accuracy would describe the demo
rather than the scanner.
