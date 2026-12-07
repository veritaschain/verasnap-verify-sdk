// Fixed synthetic signature fixture, not a production verifier.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const v = JSON.parse(fs.readFileSync(path.join(__dirname, "fixed-signature.json"), "utf8"));
const body = Buffer.from(v.body_utf8_hex, "hex");
assert.equal(v.profile, "verasnap-numeric-lab/1");
assert.equal(body.toString("utf8"), JSON.stringify({CanonicalizationProfile:v.profile, Value:0}));
const domain = Buffer.from("VeraSnap-Numeric-Lab\0", "ascii");
const preimage = Buffer.concat([domain, body]);
assert.equal(crypto.createHash("sha256").update(preimage).digest("hex"), v.digest_sha256);
const pub = Buffer.from(v.public_key_x963,"hex");
assert.equal(pub.length,65);
assert.equal(pub[0],4);
const key = crypto.createPublicKey({format:"jwk", key:{
  kty:"EC",crv:"P-256",x:pub.subarray(1,33).toString("base64url"),y:pub.subarray(33).toString("base64url")
}});
const variants = [
  Buffer.concat([domain, Buffer.from(JSON.stringify({CanonicalizationProfile:v.profile,Value:false}))]),
  Buffer.from('{"Value":false}'),
  body
];
for (const [field,dsaEncoding] of [["signature_der","der"],["signature_p1363","ieee-p1363"]]) {
  const sig = Buffer.from(v[field],"hex");
  const options = {key,dsaEncoding};
  assert.equal(crypto.verify("sha256",preimage,options,sig),true);
  for (const wrong of variants) assert.equal(crypto.verify("sha256",wrong,options,sig),false);
}
console.log(JSON.stringify({node:process.version,digest:v.digest_sha256,positive:2,negative:6}));
