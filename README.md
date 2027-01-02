# provaneo-witness

A countersigning witness for a tamper-evident agent audit trail. It stamps a tenant's
checkpoints with its own key and its own clock, and refuses to countersign a second,
different history for a stretch it has already covered.

## Why it exists: a signature cannot be used against the key holder

A recorder signs each receipt with a key the tenant holds. That key proves who wrote a
record and that nobody else has altered it. It proves nothing about the one party it
cannot be used against: the holder of the key. Given the key and the spool, an operator
can edit a receipt, sign it again, recompute every `prev_hash` after it and sign the rest.
The result passes every offline check, because every offline check is a question about
that key.

This service answers a different question. A batch of receipts is hashed into a Merkle
tree and the root is sent here. It stamps the root with its own clock, signs it with its
own key, stores it where anyone can read it, and will not sign a different root for a
range it has already covered. A rewritten receipt stops matching the root that was
witnessed, and a reader who fetches the checkpoint from here, rather than from the tenant,
sees that at once.

## What it receives, and what never leaves the customer's machine

Five values: a log name, a 32-byte root, the number of leaves, and the two sequence
numbers the batch covers. No receipt, no tool, no argument, no person, no tenant
identifier beyond the log name the tenant chose. There is nothing here to leak, which is
the point: the smaller the thing that has to leave a customer's machine, the easier it is
to say yes to.

## Routes

| | |
|---|---|
| `POST /v1/checkpoints` | Submit a root. Needs a bearer token. Returns the signed checkpoint. |
| `GET /v1/logs/{log}` | Every checkpoint for a log, in order. No token. |
| `GET /v1/logs/{log}/checkpoints/{id}` | One checkpoint. No token. |
| `GET /v1/key` | The witness's public key, as a `trust-root/v1` logs entry. No token. |
| `GET /v1/health` | Whether a key is configured. |

Reading needs no token on purpose. A reader who has to ask the tenant for the checkpoint
is reading whatever the tenant chose to hand over, which is the problem this service
exists to fix.

### Submitting

```
POST /v1/checkpoints
Authorization: Bearer <token>

{ "log": "acme-prod", "root": "sha256:17822e32...", "tree_size": 8,
  "sequence_from": 0, "sequence_to": 7 }
```

The request carries no timestamp and no checkpoint identifier. Both are assigned here. A
timestamp the key holder supplied would be a timestamp the key holder could supply again,
and then the countersignature would be endorsing a date rather than establishing one.

Answers:

- **201** with the signed checkpoint.
- **200** with the same checkpoint and `"repeat": true`, when this exact batch was already
  witnessed. An interrupted attempt has to be repeatable, or a network blip would leave a
  stretch of history permanently unanchorable.
- **409** when the range is already covered by a different root, when it overlaps a
  covered range, or when it would leave a gap. A covered range answers with the checkpoint
  it holds, so the caller can see both roots.
- **403** when the log was claimed by another submitter.
- **401**, **400**, **413**, **429** as usual.

Ranges are contiguous or they are refused. A gap would let a tenant anchor around the
receipts they would rather nobody counted.

Every refused submission is stored, not only answered. Somebody asking this service to
witness a second version of a history is the most interesting event it will ever see.

## Running your own

This is the intended use. Nothing in the repository binds to anybody else's resources, and
a witness you run yourself is the only one whose availability you control.

```
wrangler d1 create provaneo-witness          # put the id in wrangler.toml
wrangler d1 execute provaneo-witness --file=schema.sql --remote
wrangler secret put WITNESS_PRIVATE_KEY_JWK  # a P-256 private key, as a JWK
wrangler secret put SUBMIT_TOKEN             # one token, or several separated by commas
wrangler deploy
```

Give it its own Worker and its own database, as the configuration here does. This service
holds the one key the recorder's operator must not have, so it should share nothing with a
service that holds receipts, or with whatever serves your website. A fault in either must
not be able to reach this key.

`SUBMIT_TOKEN` may hold several tokens separated by commas, one per submitter. A log is
claimed by the token that first anchors to it and stays with that token, which is what
stops a stranger taking an honest tenant's log name. With a single shared token that
promise cannot bite, because every submitter looks the same.

Making a key:

```
node -e 'const{webcrypto:c}=require("crypto");(async()=>{
  const k=await c.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign"]);
  const j=await c.subtle.exportKey("jwk",k.privateKey);
  console.log(JSON.stringify({kty:j.kty,crv:j.crv,x:j.x,y:j.y,d:j.d}));})()'
```

Keep the output out of version control and out of a shell history. Paste it straight into
`wrangler secret put` or the Cloudflare dashboard.

Then point a recorder at it, and publish the witness's `GET /v1/key` output in the `logs`
array of the trust root you hand to whoever checks your receipts. A checkpoint is only
worth anything to a reader who holds the key it was signed with.

## Who should run it

Not you, if you can help it. The whole value of a countersignature is that it comes from a
party the key holder does not control, so the best witness is one somebody else operates:
an auditor, a parent company, a customer, a counterparty. Running your own closes the gap
where a record is changed carelessly or by someone who should not have had the key. It
does not close the gap where the operator decides to rewrite history, because the operator
also holds the witness.

That is worth saying plainly rather than selling around. If the only witness in the picture
is yours, say so to whoever reads your receipts.

## The instance Provaneo runs

There is one, and it is not open to outside users. It has a single submit token, which is
ours, so the claim on a log name cannot bite there either. It exists because the behaviour
in this repository had to be proved against a deployed service rather than only a local
one, and it is where our own demonstrations anchor.

Do not configure it as your witness. There is no public address for it in this repository
on purpose, since a default address would be the one thing everybody used, which would make
the witness a single point of trust and of failure at the same time.

## Testing

The canonicalisation test needs nothing but Node, and there is no dependency to install
because this service has none:

```
node --test test/jcs.test.mjs
```

The canonicalisation test carries bytes taken from the Rust reader. If that test fails,
this service is signing something the reader cannot check, which is worse than not signing
at all.

The HTTP suite needs a running instance, and that takes three things the suite cannot
supply for itself: `wrangler`, a local database with the schema in it, and a key and
tokens for local development. Each step below is needed on a fresh clone, and the suite
fails every case without it.

`wrangler` comes from npm. Install it, or write `npx wrangler` wherever the commands
below say `wrangler`:

```
npm install -g wrangler
```

The local instance keeps its own database, which has nothing to do with any database you
have deployed and starts out empty. So the schema goes in with `--local`, where a
deployment used `--remote`:

```
wrangler d1 execute provaneo-witness --file=schema.sql --local
```

`wrangler secret put` sets a secret on a deployed Worker, and `wrangler dev` does not read
those. Local development reads `.dev.vars`, so the key from the snippet above goes there,
together with the tokens you want the suite to present. Two, separated by a comma,
because one of the cases checks that a log stays with the submitter that claimed it.
`.dev.vars` is in `.gitignore` and belongs nowhere else:

```
KEY=$(node -e 'const{webcrypto:c}=require("crypto");(async()=>{
  const k=await c.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign"]);
  const j=await c.subtle.exportKey("jwk",k.privateKey);
  console.log(JSON.stringify({kty:j.kty,crv:j.crv,x:j.x,y:j.y,d:j.d}));})()')
printf 'WITNESS_PRIVATE_KEY_JWK=%s\nSUBMIT_TOKEN=tokenone,tokentwo\n' "$KEY" > .dev.vars
```

A key made here signs test checkpoints and nothing else, so it can be thrown away with
the database.

Then the instance in one terminal:

```
wrangler dev --local --port 8787
```

and the suite in another:

```
WITNESS_URL=http://127.0.0.1:8787 \
  WITNESS_TOKEN=tokenone WITNESS_TOKEN_TWO=tokentwo \
  node --test test/witness.test.mjs
```

If every case fails at once, ask the instance what it thinks it has:
`curl http://127.0.0.1:8787/v1/health`. An answer of `"configured": false` means
`.dev.vars` was not read, and an answer of `"configured": true` with the cases still
failing means the schema is not in the local database.

## What it is not

It is not a public transparency log. It says a root was shown to a party the key holder
does not control, not that it was shown to the world. A reader of a checkpoint from here
is trusting this service not to have signed two histories under one log name and shown
each of them to a different person. A public log replaces that trust with a proof. This
service is not one.
