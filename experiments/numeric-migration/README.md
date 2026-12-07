# Numeric migration parity lab (experimental)

This is a synthetic test-only exercise, not an assigned proof version, normative CPP/VAP change or production verifier. The existing SDK's legacy JCS implementation, historical fixtures, verification paths and dependencies are untouched. No private application source, production proof or private key is included.

The experiment pins an ASCII domain and a synthetic profile in the body. Number/boolean distinction and signature separation are tested against fixed SHA-256 expectations. Historical number/boolean equality is a projection ambiguity, not a SHA-256 collision or a universal assertion about all existing evidence.

The Python candidate uses shortest-roundtrip float text with ECMAScript notation thresholds. A bounded deterministic corpus of 2048 binary64 values is compared with an independently generated Node.js 22.16.0 JSON.stringify oracle (SHA-256 of ordered ASCII lines). The generator uses the first eight bytes of SHA-256("verasnap-numeric-vector:" + decimal index) as big-endian binary64; nonfinite values would be skipped. Both local Node.js and Python produced count 2048 and digest 94272158ae222807b98a8764093b17403044c964b630d34caeba36d388dc4a02. This is sampled agreement, not a proof of full ECMAScript serialization equivalence.

Raw admission additionally rejects duplicate names (including escaped aliases), nonfinite numbers, integer literals not exactly representable as binary64, non-printable-ASCII strings/keys, and inputs outside bounded size/depth/node limits. Fractional/exponent literals are rounded to binary64 at parsing. This is narrower than general JSON/JCS and is not a claim that other platform parsers admit the same inputs. The caller's expected experimental profile is mandatory, with no legacy fallback; these tests exercise only synthetic preimages, not a new live proof verifier.

Reproduction from repository root:
- `python -m pip install '.[test]'`
- `python -m pytest -q tests/test_numeric_migration_lab.py`
- `node experiments/numeric-migration/oracle.cjs` (optional independent reproduction of the numeric corpus)

Remaining gates: production proof-format selection and trusted minimum policy, strict Unicode and raw admission contract across platforms, historical evidence handling, full-format vectors, Android parity and independent reproduction. Do not merge or release merely because these tests pass.
