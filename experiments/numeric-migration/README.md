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

## Fixed signed-byte exchange (follow-up)

The [earlier SDK run](https://github.com/veritaschain/verasnap-verify-sdk/actions/runs/47745851644) at `2f0d8712e1ff7b8a6fc0b6bc070da8554d0a6032` recorded 223 passing tests on each of Python 3.10, 3.12 and 3.13. It predates the fixed-signature follow-up.

`fixed-signature.json` is a synthetic fixture generated locally with an ephemeral P-256 key using Python cryptography. Only the public point, exact body bytes, digest and signature (DER and raw P1363 encodings) are retained. The Python test and Node.js oracle must accept both encodings for the exact lab preimage and reject both for the changed type, legacy projection and omitted domain. They do not test real capture claims or trust enrollment. Node.js CI now reruns the existing numerical oracle and this fixed-byte oracle. No SDK production path, dependency or existing fixture has been changed. Fresh CI is required for this revision.

## Shared raw-byte admission matrix

[Run 47746360836](https://github.com/veritaschain/verasnap-verify-sdk/actions/runs/47746360836) on `20573f4a1056b1c9b34365bc5971ade92107d5e5` passed the fixed-signature test on Python 3.10/3.12/3.13 (224 tests each) and the Node numerical/signature oracle (two positive and six negative signature checks).

The next experiment freezes 46 raw-input cases in `raw-admission-vectors.json`: 18 admitted cases with exact expected canonical bodies and 28 rejections. Each row supplies UTF-8 text (or explicitly hex-encoded bytes), optional trailing-space count, caller profile override and a canonical string or null for rejection. These are authored expectations, not output regenerated from the Python candidate. Includes byte/depth/node limit boundaries, duplicate decoded member names, exact versus inexact integer tokens, rounded fractional/exponent tokens (including underflow), invalid UTF-8/BOM, control escapes, non-ASCII and malformed syntax, caller-pin mismatch and reserved fields. All limits and ASCII restrictions are experiment-local; this is not full JCS or CPP admission. The iOS test-only parser will consume the same fixture offline. Fresh CI is required. Android and independently operated implementations remain untested.
