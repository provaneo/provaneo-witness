// The witness: it countersigns a tenant's checkpoints and refuses to countersign a
// second, different history for a range it has already covered.
//
// Why it exists. A tenant holds the key that signs their own receipts. That key proves
// who wrote a record and that nobody else changed it afterwards, and it proves nothing at
// all about the one person it cannot speak against: the key holder. Given the key and the
// spool, an operator can edit a receipt, re-sign it, recompute every prev_hash after it
// and re-sign the rest. The result passes every offline check, because every offline
// check is a question about that key.
//
// The answer is a second party. A batch of receipts is hashed into a Merkle tree and the
// root is sent here. This service stamps it with its own clock, signs it with its own key,
// stores it where anyone can read it, and will not sign a different root for a range it
// has already covered. Afterwards, the key holder can still rewrite the spool, but every
// rewritten receipt stops matching the root that was witnessed, and a reader who fetches
// the checkpoint from here rather than from the tenant sees that at once.
//
// What this service receives is a 32-byte hash, two sequence numbers, a count and a log
// name. No receipt, no tool, no argument, no person, no tenant identifier beyond the log
// name the tenant chose. There is nothing here to leak, which is deliberate: the smaller
// the thing that has to leave the customer's machine, the easier it is to say yes to.
//
// What it does not do. It is not a public transparency log. It says that a root was shown
// to a party the key holder does not control, not that it was shown to the world. Anyone
// reading a checkpoint from here is trusting this service not to have signed two
// histories; a public log replaces that trust with a proof, and this is not one.

import { sign, publicJwk } from "./sign.js";

const MAX_BODY_BYTES = 4096;
const MAX_CHECKPOINTS_LISTED = 1000;

// Per minute, per Cloudflare location, in the same shape as the collector. A recorder
// anchoring every sixty seconds makes one call a minute, so sixty is already generous.
const SUBMIT_CALLS_A_MINUTE = 60;
const READ_CALLS_A_MINUTE = 600;
const REFUSED_CALLS_A_MINUTE = 20;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "POST" && path === "/v1/checkpoints") {
      return submit(request, env);
    }
    if (request.method === "GET" && path === "/v1/health") {
      return answer(200, { ok: true, configured: Boolean(env.WITNESS_PRIVATE_KEY_JWK) });
    }
    if (request.method === "GET" && path === "/v1/key") {
      return witnessKey(request, env);
    }
    const one = path.match(/^\/v1\/logs\/([^/]+)\/checkpoints\/([^/]+)$/);
    if (request.method === "GET" && one) {
      return readOne(request, env, decodeURIComponent(one[1]), decodeURIComponent(one[2]));
    }
    const all = path.match(/^\/v1\/logs\/([^/]+)$/);
    if (request.method === "GET" && all) {
      return readLog(request, env, decodeURIComponent(all[1]), url);
    }
    return answer(404, { error: "no such route" });
  },
};

// ---------------------------------------------------------------- submission

async function submit(request, env) {
  if (!env.WITNESS_PRIVATE_KEY_JWK || !env.SUBMIT_TOKEN) {
    // A witness with no key would hand back unsigned checkpoints, which is worse than
    // none at all: it looks like the gap is closed.
    return answer(503, { error: "witness is not configured" });
  }
  const token = presented(request);
  if (!accepted(token, env.SUBMIT_TOKEN)) {
    if (await tooMany(env, `refused:${caller(request)}`, REFUSED_CALLS_A_MINUTE)) {
      return answer(429, { error: "too many requests" });
    }
    return answer(401, { error: "bad token" });
  }
  const fp = await fingerprint(token);
  if (await tooMany(env, `submit:${fp}`, SUBMIT_CALLS_A_MINUTE)) {
    return answer(429, { error: "too many requests" });
  }

  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) {
    return answer(413, { error: "body too large" });
  }
  let asked;
  try {
    asked = JSON.parse(text);
  } catch (e) {
    return answer(400, { error: `body is not JSON: ${e.message}` });
  }
  const fault = shapeOf(asked);
  if (fault) {
    return answer(400, { error: fault });
  }

  const held = await env.DB.prepare(
    "SELECT token_fp, count, last_sequence_to FROM logs WHERE log = ?",
  )
    .bind(asked.log)
    .first();

  // A log name is claimed by whoever anchors to it first, and stays with that submitter.
  // Without this, a stranger could take an honest tenant's log name and the honest
  // tenant would find their own history refused as a fork of somebody else's.
  if (held && held.token_fp !== fp) {
    return answer(403, { error: "this log was claimed by another submitter" });
  }

  // An exact resubmission is a retry, not a fork. A recorder that loses the answer to a
  // call it already made has to be able to ask again, or an interrupted network leaves
  // its history permanently unanchorable.
  const same = await env.DB.prepare(
    "SELECT body FROM checkpoints WHERE log = ? AND sequence_from = ?",
  )
    .bind(asked.log, asked.sequence_from)
    .first();
  if (same) {
    const stored = JSON.parse(same.body);
    if (
      stored.root === asked.root &&
      stored.tree_size === asked.tree_size &&
      stored.sequence_to === asked.sequence_to
    ) {
      return answer(200, { checkpoint: stored, repeat: true });
    }
    await recordConflict(env, asked, fp, "a different root for a range already witnessed", stored);
    return answer(409, {
      error: "the witness already holds a checkpoint for this range, with a different root",
      held: stored,
      offered: { root: asked.root, tree_size: asked.tree_size, sequence_to: asked.sequence_to },
    });
  }

  if (held) {
    const next = held.last_sequence_to + 1;
    if (asked.sequence_from < next) {
      const overlapping = await env.DB.prepare(
        "SELECT body FROM checkpoints WHERE log = ? AND sequence_to >= ? ORDER BY n LIMIT 1",
      )
        .bind(asked.log, asked.sequence_from)
        .first();
      const stored = overlapping ? JSON.parse(overlapping.body) : null;
      await recordConflict(env, asked, fp, "overlaps a range already witnessed", stored);
      return answer(409, {
        error: "the witness already covers part of this range",
        covered_to: held.last_sequence_to,
        held: stored,
      });
    }
    if (asked.sequence_from > next) {
      // A gap would let a tenant anchor around the receipts they would rather nobody
      // counted. Ranges are contiguous or they are refused.
      await recordConflict(env, asked, fp, "would leave a gap", null);
      return answer(409, {
        error: "a checkpoint must start where the last one ended",
        expected_sequence_from: next,
      });
    }
  }

  const n = held ? held.count : 0;
  const checkpoint = {
    schema: "checkpoint/v1",
    checkpoint_id: `ckpt_${String(n).padStart(8, "0")}`,
    log: asked.log,
    root: asked.root,
    tree_size: asked.tree_size,
    sequence_from: asked.sequence_from,
    sequence_to: asked.sequence_to,
    // The witness's own clock, not the submitter's. A time the key holder chose would be
    // a time the key holder could choose again, and then the countersignature would be
    // endorsing a date rather than establishing one.
    timestamp: new Date().toISOString().replace(/(\.\d{3})\d*Z$/, "$1Z"),
  };
  checkpoint.signature = {
    alg: "ecdsa-p256-sha256",
    key_id: env.WITNESS_KEY_ID || "provaneo-witness/2026",
    value: await sign(env, checkpoint),
  };

  const body = JSON.stringify(checkpoint);
  try {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO checkpoints (log, n, checkpoint_id, root, tree_size, sequence_from,
                                  sequence_to, timestamp, token_fp, body)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        checkpoint.log,
        n,
        checkpoint.checkpoint_id,
        checkpoint.root,
        checkpoint.tree_size,
        checkpoint.sequence_from,
        checkpoint.sequence_to,
        checkpoint.timestamp,
        fp,
        body,
      ),
      env.DB.prepare(
        `INSERT INTO logs (log, token_fp, created_at, count, last_sequence_to)
         VALUES (?, ?, ?, 1, ?)
         ON CONFLICT(log) DO UPDATE SET count = count + 1, last_sequence_to = excluded.last_sequence_to`,
      ).bind(checkpoint.log, fp, checkpoint.timestamp, checkpoint.sequence_to),
    ]);
  } catch (e) {
    // The unique index on (log, sequence_from) is what makes two simultaneous
    // submissions resolve into one stored history rather than a fork.
    if (String(e).includes("UNIQUE")) {
      return answer(409, { error: "another submission for this range arrived first" });
    }
    throw e;
  }

  return answer(201, { checkpoint });
}

async function recordConflict(env, asked, fp, reason, held) {
  // A refused submission is the most interesting thing this service sees, so it is kept
  // rather than only answered. Someone asking it to witness a second version of a history
  // is exactly the event the product is about.
  await env.DB.prepare(
    `INSERT INTO conflicts (log, root, tree_size, sequence_from, sequence_to, offered_at,
                            reason, held_checkpoint_id, token_fp)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      asked.log,
      asked.root,
      asked.tree_size,
      asked.sequence_from,
      asked.sequence_to,
      new Date().toISOString(),
      reason,
      held ? held.checkpoint_id : null,
      fp,
    )
    .run();
}

function shapeOf(asked) {
  if (asked === null || typeof asked !== "object" || Array.isArray(asked)) {
    return "body is not an object";
  }
  const known = ["log", "root", "tree_size", "sequence_from", "sequence_to"];
  for (const name of Object.keys(asked)) {
    if (!known.includes(name)) return `unknown member: ${name}`;
  }
  if (typeof asked.log !== "string" || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(asked.log)) {
    return "log is 1 to 64 characters of lower-case letters, digits, dot, dash or underscore";
  }
  if (typeof asked.root !== "string" || !/^sha256:[0-9a-f]{64}$/.test(asked.root)) {
    return "root is sha256: followed by 64 lower-case hex characters";
  }
  for (const name of ["tree_size", "sequence_from", "sequence_to"]) {
    if (!Number.isSafeInteger(asked[name]) || asked[name] < 0) {
      return `${name} is a whole number, zero or more`;
    }
  }
  if (asked.tree_size < 1) return "tree_size is at least 1";
  if (asked.sequence_to < asked.sequence_from) return "sequence_to is before sequence_from";
  const span = asked.sequence_to - asked.sequence_from + 1;
  if (asked.tree_size > span) {
    // The tree may hold fewer leaves than the range spans, because a receipt the
    // operator's overflow policy discarded still spent its sequence number. More leaves
    // than numbers is not a thing that can happen.
    return `tree_size ${asked.tree_size} is larger than the ${span} sequence numbers the range covers`;
  }
  return null;
}

// ------------------------------------------------------------------- reading
//
// Reading needs no token. A reader who has to ask the tenant for the checkpoint is
// reading whatever the tenant chose to hand over, which is the problem this service is
// here to fix, so the checkpoints are public and the whole log is readable in order.

async function readOne(request, env, log, id) {
  if (await tooMany(env, `read:${caller(request)}`, READ_CALLS_A_MINUTE)) {
    return answer(429, { error: "too many requests" });
  }
  const row = await env.DB.prepare(
    "SELECT body FROM checkpoints WHERE log = ? AND checkpoint_id = ?",
  )
    .bind(log, id)
    .first();
  if (!row) return answer(404, { error: "no such checkpoint" });
  return answer(200, JSON.parse(row.body));
}

async function readLog(request, env, log, url) {
  if (await tooMany(env, `read:${caller(request)}`, READ_CALLS_A_MINUTE)) {
    return answer(429, { error: "too many requests" });
  }
  const from = whole(url.searchParams.get("from"), 0);
  const limit = clamp(whole(url.searchParams.get("limit"), 100), 1, MAX_CHECKPOINTS_LISTED);
  const held = await env.DB.prepare("SELECT count, last_sequence_to FROM logs WHERE log = ?")
    .bind(log)
    .first();
  if (!held) return answer(404, { error: "no such log" });
  const rows = await env.DB.prepare(
    "SELECT body FROM checkpoints WHERE log = ? AND n >= ? ORDER BY n LIMIT ?",
  )
    .bind(log, from, limit)
    .all();
  return answer(200, {
    log,
    checkpoints_held: held.count,
    covered_to: held.last_sequence_to,
    checkpoints: rows.results.map((r) => JSON.parse(r.body)),
  });
}

async function witnessKey(request, env) {
  if (!env.WITNESS_PRIVATE_KEY_JWK) {
    return answer(503, { error: "witness is not configured" });
  }
  if (await tooMany(env, `read:${caller(request)}`, READ_CALLS_A_MINUTE)) {
    return answer(429, { error: "too many requests" });
  }
  // Shaped as a trust-root/v1 logs entry, with the log name left to the reader to fill
  // in, because one witness key countersigns every log it holds.
  return answer(200, {
    alg: "ecdsa-p256-sha256",
    key_id: env.WITNESS_KEY_ID || "provaneo-witness/2026",
    public_key: await publicJwk(env),
  });
}

// -------------------------------------------------------------------- shared

// An absent parameter takes the fallback. Number(null) is zero, so a plainer version of
// this read `?limit=` as a request for nothing and answered an empty log, which looks
// exactly like a log with nothing in it.
function whole(text, fallback) {
  if (text === null || text === undefined || text.trim() === "") return fallback;
  const n = Number(text);
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
}

function clamp(n, low, high) {
  return Math.min(Math.max(n, low), high);
}

function presented(request) {
  const header = request.headers.get("authorization") || "";
  const match = header.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : "";
}

// SUBMIT_TOKEN may hold several tokens, separated by commas, one per submitter. A log is
// claimed by the token that first anchored to it, and with one shared token that promise
// cannot bite, because every submitter looks the same. Several tokens is what makes it
// real, and is how a second customer is added.
function accepted(presentedToken, configured) {
  return configured
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t.length > 0)
    .some((t) => matches(presentedToken, t));
}

// Constant time in the length of the configured token, so a wrong token tells the caller
// nothing about how much of it was right.
function matches(presentedToken, configured) {
  if (presentedToken.length !== configured.length) return false;
  let difference = 0;
  for (let i = 0; i < configured.length; i++) {
    difference |= presentedToken.charCodeAt(i) ^ configured.charCodeAt(i);
  }
  return difference === 0;
}

async function fingerprint(token) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return [...new Uint8Array(digest).slice(0, 8)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function caller(request) {
  return request.headers.get("cf-connecting-ip") || "unknown";
}

async function tooMany(env, key, limit) {
  if (!env.RATE_LIMIT) return false;
  const { success } = await env.RATE_LIMIT.limit({ key, delta: Math.ceil(600 / limit) });
  return !success;
}

function answer(status, body) {
  return new Response(JSON.stringify(body, null, 2) + "\n", {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}
