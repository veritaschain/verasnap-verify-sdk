"""Cross-runtime numeric evidence; no new production canonicalization dispatch."""
import hashlib
import importlib.util
import math
import struct
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from verasnap_verify.proof import jcs

_spec = importlib.util.spec_from_file_location(
    "numeric_lab", Path(__file__).resolve().parents[1] / "experiments/numeric-migration/numeric_lab.py"
)
lab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lab)

ZERO = b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":0}'
FALSE = b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":false}'


def test_signed_domain_and_type_binding():
    zero = lab.digest(ZERO, expected_profile=lab.PROFILE)
    flag = lab.digest(FALSE, expected_profile=lab.PROFILE)
    assert zero.hex() == "8a98928fb93d47d042dc5fba2c6dc5959194d6e079908a1cbc20377b1b313b8a"
    assert flag.hex() == "9fe7947d168478a7435da9d4591969b328925ad5fc2dff3fb7101bcfba453c35"
    assert zero != flag
    old_zero = hashlib.sha256(jcs.canonicalize({"Value": 0})).digest()
    old_flag = hashlib.sha256(jcs.canonicalize({"Value": False})).digest()
    assert old_zero == old_flag  # legacy projection, not a hash primitive collision
    private = ec.generate_private_key(ec.SECP256R1())
    alg = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    public = private.public_key()
    sig = private.sign(zero, alg)
    public.verify(sig, zero, alg)
    for wrong in (flag, old_zero):
        with pytest.raises(InvalidSignature):
            public.verify(sig, wrong, alg)
    old_sig = private.sign(old_zero, alg)
    public.verify(old_sig, old_flag, alg)
    with pytest.raises(InvalidSignature):
        public.verify(old_sig, zero, alg)


@pytest.mark.parametrize("bits,expected", [
    ("0000000000000000", "0"), ("8000000000000000", "0"),
    ("0000000000000001", "5e-324"), ("8000000000000001", "-5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"),
    ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("3e7ad7f29abcaf48", "1e-7"),
    ("444b1ae4d6e2ef50", "1e+21"),
])
def test_explicit_binary64_boundaries(bits, expected):
    assert lab.binary64_text(struct.unpack(">d", bytes.fromhex(bits))[0]) == expected


def test_node_oracle_sample_digest():
    report = hashlib.sha256()
    count = 0
    for i in range(2048):
        raw = hashlib.sha256(f"verasnap-numeric-vector:{i}".encode("ascii")).digest()[:8]
        value = struct.unpack(">d", raw)[0]
        if not math.isfinite(value):
            continue
        report.update((raw.hex() + ":" + lab.binary64_text(value) + "\n").encode("ascii"))
        count += 1
    assert count == 2048
    assert report.hexdigest() == "94272158ae222807b98a8764093b17403044c964b630d34caeba36d388dc4a02"


@pytest.mark.parametrize("raw", [
    b'{}',
    b'{"CanonicalizationProfile":"unknown"}',
    b'{"CanonicalizationProfile":1}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":0,"Value":false}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":{"x":1,"\\u0078":2}}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":9007199254740993}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":NaN}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":1e400}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":"\\r\\n"}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":"\\ud800"}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","EventHash":"x"}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Signature":"x"}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":' + b'[' * 20 + b'0' + b']' * 20 + b'}',
    b'{"CanonicalizationProfile":"verasnap-numeric-lab/1","Value":[' + b'0,' * 256 + b'0]}',
    b" " * 16385,
])
def test_raw_admission_rejects(raw):
    with pytest.raises(lab.LabError):
        lab.digest(raw, expected_profile=lab.PROFILE)


def test_no_outer_selector_fallback():
    with pytest.raises(lab.LabError):
        lab.digest(ZERO, expected_profile="legacy")
    assert lab.admit_and_preimage(ZERO, expected_profile=lab.PROFILE) == lab.DOMAIN + ZERO
    assert lab.digest(b'{"Value":-0.0,"CanonicalizationProfile":"verasnap-numeric-lab/1"}',
                      expected_profile=lab.PROFILE) == lab.digest(ZERO, expected_profile=lab.PROFILE)


def test_fixed_cross_runtime_signature():
    import json
    v = json.loads((Path(__file__).resolve().parents[1] /
                    "experiments/numeric-migration/fixed-signature.json").read_text())
    assert v["profile"] == lab.PROFILE
    body = bytes.fromhex(v["body_utf8_hex"])
    assert body == ZERO
    digest = lab.digest(body, expected_profile=v["profile"])
    assert digest.hex() == v["digest_sha256"]
    public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), bytes.fromhex(v["public_key_x963"]))
    der = bytes.fromhex(v["signature_der"])
    raw = bytes.fromhex(v["signature_p1363"])
    assert len(raw) == 64
    r, s = utils.decode_dss_signature(der)
    assert r.to_bytes(32, "big") + s.to_bytes(32, "big") == raw
    alg = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    for sig in (der, utils.encode_dss_signature(
            int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))):
        public.verify(sig, digest, alg)
        for wrong in (lab.digest(FALSE, expected_profile=lab.PROFILE),
                      hashlib.sha256(jcs.canonicalize({"Value": 0})).digest(),
                      hashlib.sha256(body).digest()):
            with pytest.raises(InvalidSignature):
                public.verify(sig, wrong, alg)


# One shared, immutable raw-byte matrix; expected canonical bytes are stated
# independently of the candidate under test. Each row is a separate pytest case.
import json as _json
_RAW_VECTORS = _json.loads((Path(__file__).resolve().parents[1] /
                           "experiments/numeric-migration/raw-admission-vectors.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("vector", _RAW_VECTORS, ids=[v["id"] for v in _RAW_VECTORS])
def test_shared_raw_admission_vector(vector):
    raw = (bytes.fromhex(vector["rawHex"]) if "rawHex" in vector else
           vector["raw"].encode("utf-8"))
    raw += b" " * vector.get("trailingSpaces", 0)
    pin = vector.get("expectedProfile", lab.PROFILE)
    if vector["canonical"] is None:
        with pytest.raises(lab.LabError):
            lab.admit_and_preimage(raw, expected_profile=pin)
    else:
        expected = lab.DOMAIN + vector["canonical"].encode("ascii")
        assert lab.admit_and_preimage(raw, expected_profile=pin) == expected
        assert lab.digest(raw, expected_profile=pin) == hashlib.sha256(expected).digest()
