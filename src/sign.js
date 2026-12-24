// The witness key. It lives here and nowhere else, which is the entire reason this
// service exists: a tenant holds the key that signs their receipts, so a signature by
// that key cannot tell anyone whether the record was written when it says it was. A
// countersignature by a key the tenant does not hold can.

import { canonicalize } from "./jcs.js";

// The eight members the receipt/v1 specification says a checkpoint signature covers:
// the checkpoint with its own signature member removed. Listed rather than derived, so
// an added member cannot silently change what is signed.
const SIGNED_MEMBERS = [
  "schema",
  "checkpoint_id",
  "log",
  "root",
  "tree_size",
  "sequence_from",
  "sequence_to",
  "timestamp",
];

export function signedBody(checkpoint) {
  const body = {};
  for (const name of SIGNED_MEMBERS) body[name] = checkpoint[name];
  return body;
}

export function signedBytes(checkpoint) {
  return canonicalize(signedBody(checkpoint));
}

let cached = null;

async function privateKey(env) {
  if (cached) return cached;
  const jwk = JSON.parse(env.WITNESS_PRIVATE_KEY_JWK);
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.d !== "string") {
    throw new Error("the witness key is not a P-256 private key");
  }
  cached = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d, ext: false, key_ops: ["sign"] },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  return cached;
}

export async function publicJwk(env) {
  const jwk = JSON.parse(env.WITNESS_PRIVATE_KEY_JWK);
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
}

// WebCrypto's ECDSA produces the raw r||s pair, which is the one encoding receipt/v1
// accepts. No DER anywhere, so there is only ever one set of bytes for one signature.
export async function sign(env, checkpoint) {
  const key = await privateKey(env);
  const raw = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    signedBytes(checkpoint),
  );
  const bytes = new Uint8Array(raw);
  if (bytes.length !== 64) {
    throw new Error(`signature is ${bytes.length} bytes, not 64`);
  }
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}
