// The canonicaliser has to agree with the Rust reader byte for byte, or a checkpoint this
// service signs is a checkpoint nobody can check. The first vector below was taken from
// the Rust implementation's own output, so a change on either side shows up here.

import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalize } from "../src/jcs.js";
import { signedBody } from "../src/sign.js";

const text = (v) => new TextDecoder().decode(canonicalize(v));

test("a checkpoint canonicalises to the bytes the Rust reader produces", () => {
  const checkpoint = {
    schema: "checkpoint/v1",
    checkpoint_id: "ckpt_00000000",
    log: "demo-payments",
    root: "sha256:17822e3206e36394a22b941932048a4866722b60cf7c7c69274196d3ffaae705",
    tree_size: 8,
    sequence_from: 0,
    sequence_to: 7,
    timestamp: "2026-12-24T08:30:54.289Z",
    signature: { alg: "ecdsa-p256-sha256", key_id: "x", value: "y" },
  };
  assert.equal(
    text(signedBody(checkpoint)),
    '{"checkpoint_id":"ckpt_00000000","log":"demo-payments",' +
      '"root":"sha256:17822e3206e36394a22b941932048a4866722b60cf7c7c69274196d3ffaae705",' +
      '"schema":"checkpoint/v1","sequence_from":0,"sequence_to":7,' +
      '"timestamp":"2026-12-24T08:30:54.289Z","tree_size":8}',
  );
});

test("the signature member is never part of what is signed", () => {
  const body = signedBody({
    schema: "checkpoint/v1",
    checkpoint_id: "a",
    log: "b",
    root: "c",
    tree_size: 1,
    sequence_from: 0,
    sequence_to: 0,
    timestamp: "t",
    signature: { value: "should not appear" },
    something_else: "should not appear either",
  });
  assert.equal(Object.keys(body).length, 8);
  assert.ok(!text(body).includes("should not appear"));
});

test("members are sorted, not left in the order they were written", () => {
  assert.equal(text({ b: 1, a: 2, C: 3 }), '{"C":3,"a":2,"b":1}');
});

test("control characters take their short escapes", () => {
  assert.equal(text({ a: "x\ny\tz\u0001" }), '{"a":"x\\ny\\tz\\u0001"}');
});

test("anything that is not a string, a whole number or an object is refused", () => {
  for (const bad of [{ a: 1.5 }, { a: null }, { a: true }, { a: [1] }, { a: 2 ** 60 }]) {
    assert.throws(() => canonicalize(bad), /cannot canonicalise|safe integer/);
  }
});
