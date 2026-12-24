// The service, over HTTP, against a running instance. Point it at a local one:
//
//   wrangler dev --local --port 8787
//   WITNESS_URL=http://127.0.0.1:8787 WITNESS_TOKEN=... node --test test/witness.test.mjs
//
// Every run uses a fresh log name, because the one thing this service promises is that a
// log never changes, which also means a test cannot reuse one.

import { test, before } from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";

const BASE = process.env.WITNESS_URL;
const TOKEN = process.env.WITNESS_TOKEN;
const skip = BASE ? false : "set WITNESS_URL and WITNESS_TOKEN to run these";

const LOG = `t-${Math.random().toString(36).slice(2, 10)}`;
const root = (n) => "sha256:" + String(n).padStart(2, "0").repeat(32);

async function post(body, token = TOKEN) {
  const response = await fetch(`${BASE}/v1/checkpoints`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

async function get(path) {
  const response = await fetch(`${BASE}${path}`);
  return { status: response.status, body: await response.json() };
}

let key;
before(async () => {
  if (skip) return;
  const { body } = await get("/v1/key");
  key = await webcrypto.subtle.importKey(
    "jwk",
    { ...body.public_key, ext: true, key_ops: ["verify"] },
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
});

test("health says whether a key is configured", { skip }, async () => {
  const { status, body } = await get("/v1/health");
  assert.equal(status, 200);
  assert.equal(body.configured, true);
});

test("a wrong token gets nothing", { skip }, async () => {
  const { status } = await post({ log: LOG, root: root(1), tree_size: 1, sequence_from: 0, sequence_to: 0 }, "x".repeat(28));
  assert.equal(status, 401);
});

test("a checkpoint comes back signed by the witness, not by the submitter", { skip }, async () => {
  const { status, body } = await post({
    log: LOG,
    root: root(1),
    tree_size: 5,
    sequence_from: 0,
    sequence_to: 4,
  });
  assert.equal(status, 201);
  const c = body.checkpoint;
  assert.equal(c.schema, "checkpoint/v1");
  assert.equal(c.root, root(1));
  assert.equal(c.signature.alg, "ecdsa-p256-sha256");

  const { signature, ...signed } = c;
  const members = Object.keys(signed).sort();
  const canonical =
    "{" +
    members.map((k) => JSON.stringify(k) + ":" + JSON.stringify(signed[k])).join(",") +
    "}";
  const raw = Uint8Array.from(atob(signature.value), (ch) => ch.charCodeAt(0));
  assert.equal(raw.length, 64, "a raw r||s pair, never DER");
  assert.ok(
    await webcrypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      raw,
      new TextEncoder().encode(canonical),
    ),
    "the signature checks out against the published witness key",
  );
});

test("the timestamp is the witness's, not the submitter's", { skip }, async () => {
  // The request carries no timestamp at all, which is the point: a time the key holder
  // supplied would be a time the key holder could supply again.
  const { body } = await get(`/v1/logs/${LOG}`);
  const stamped = Date.parse(body.checkpoints[0].timestamp);
  assert.ok(Math.abs(Date.now() - stamped) < 10 * 60 * 1000);
});

test("the same batch again is the same checkpoint, not a second one", { skip }, async () => {
  const again = await post({
    log: LOG,
    root: root(1),
    tree_size: 5,
    sequence_from: 0,
    sequence_to: 4,
  });
  assert.equal(again.status, 200);
  assert.equal(again.body.repeat, true);
  const { body } = await get(`/v1/logs/${LOG}`);
  assert.equal(body.checkpoints_held, 1);
});

test("a different root for a witnessed range is refused, and the held one is returned", { skip }, async () => {
  const { status, body } = await post({
    log: LOG,
    root: root(9),
    tree_size: 5,
    sequence_from: 0,
    sequence_to: 4,
  });
  assert.equal(status, 409);
  assert.equal(body.held.root, root(1));
  assert.equal(body.offered.root, root(9));
});

test("a batch that would leave a gap is refused", { skip }, async () => {
  const { status, body } = await post({
    log: LOG,
    root: root(2),
    tree_size: 2,
    sequence_from: 9,
    sequence_to: 10,
  });
  assert.equal(status, 409);
  assert.equal(body.expected_sequence_from, 5);
});

test("a batch that overlaps a witnessed range is refused", { skip }, async () => {
  const { status } = await post({
    log: LOG,
    root: root(2),
    tree_size: 2,
    sequence_from: 3,
    sequence_to: 6,
  });
  assert.equal(status, 409);
});

test("a batch that starts where the last one ended is witnessed", { skip }, async () => {
  const { status, body } = await post({
    log: LOG,
    root: root(2),
    tree_size: 3,
    sequence_from: 5,
    sequence_to: 7,
  });
  assert.equal(status, 201);
  assert.equal(body.checkpoint.checkpoint_id, "ckpt_00000001");
});

test("a token this service does not know is refused before anything else", { skip }, async () => {
  const { status, body } = await post(
    { log: LOG, root: root(3), tree_size: 1, sequence_from: 8, sequence_to: 8 },
    "another-token-that-is-wrong",
  );
  assert.equal(status, 401);
  assert.ok(body.error);
});

// Needs a second configured token, because a claim cannot bite while every submitter
// presents the same one. Set WITNESS_TOKEN_TWO to a token that is also in SUBMIT_TOKEN.
test("a log stays with the submitter that claimed it", { skip }, async (t) => {
  const second = process.env.WITNESS_TOKEN_TWO;
  if (!second) {
    t.skip("set WITNESS_TOKEN_TWO to a second configured token");
    return;
  }
  const taken = await post(
    { log: LOG, root: root(3), tree_size: 1, sequence_from: 8, sequence_to: 8 },
    second,
  );
  assert.equal(taken.status, 403);
  assert.match(taken.body.error, /claimed by another submitter/);

  // And the second token can still start a log of its own.
  const own = `${LOG}-two`;
  const mine = await post(
    { log: own, root: root(4), tree_size: 1, sequence_from: 0, sequence_to: 0 },
    second,
  );
  assert.equal(mine.status, 201);
});

test("a malformed request is refused with the reason", { skip }, async () => {
  for (const [body, expected] of [
    [{ log: "UPPER", root: root(1), tree_size: 1, sequence_from: 0, sequence_to: 0 }, /log is/],
    [{ log: LOG, root: "sha256:short", tree_size: 1, sequence_from: 0, sequence_to: 0 }, /root is/],
    [{ log: LOG, root: root(1), tree_size: 0, sequence_from: 0, sequence_to: 0 }, /tree_size/],
    [{ log: LOG, root: root(1), tree_size: 9, sequence_from: 0, sequence_to: 1 }, /larger than/],
    [{ log: LOG, root: root(1), tree_size: 1, sequence_from: 5, sequence_to: 1 }, /before/],
    [{ log: LOG, root: root(1), tree_size: 1, sequence_from: 0, sequence_to: 0, extra: 1 }, /unknown member/],
  ]) {
    const answer = await post(body);
    assert.equal(answer.status, 400, JSON.stringify(body));
    assert.match(answer.body.error, expected);
  }
});

test("the whole log is readable without a token", { skip }, async () => {
  const { status, body } = await get(`/v1/logs/${LOG}`);
  assert.equal(status, 200);
  assert.equal(body.checkpoints_held, 2);
  assert.equal(body.covered_to, 7);
  assert.equal(body.checkpoints.length, 2);
  const one = await get(`/v1/logs/${LOG}/checkpoints/ckpt_00000000`);
  assert.equal(one.status, 200);
  assert.deepEqual(one.body, body.checkpoints[0]);
});

test("a log nobody has anchored to is not there", { skip }, async () => {
  const { status } = await get("/v1/logs/never-used-by-anyone");
  assert.equal(status, 404);
});
