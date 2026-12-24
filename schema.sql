-- One row a checkpoint. `body` holds the signed checkpoint exactly as it was returned,
-- because the signature covers those bytes and nothing here may reassemble them.
CREATE TABLE IF NOT EXISTS checkpoints (
  log           TEXT    NOT NULL,
  n             INTEGER NOT NULL,
  checkpoint_id TEXT    NOT NULL,
  root          TEXT    NOT NULL,
  tree_size     INTEGER NOT NULL,
  sequence_from INTEGER NOT NULL,
  sequence_to   INTEGER NOT NULL,
  timestamp     TEXT    NOT NULL,
  token_fp      TEXT    NOT NULL,
  body          TEXT    NOT NULL,
  PRIMARY KEY (log, n)
);

-- The one index that carries the promise: a log cannot hold two checkpoints starting at
-- the same sequence number, so two versions of one history cannot both be witnessed.
CREATE UNIQUE INDEX IF NOT EXISTS checkpoints_range ON checkpoints (log, sequence_from);
CREATE UNIQUE INDEX IF NOT EXISTS checkpoints_id ON checkpoints (log, checkpoint_id);

-- A log is claimed by the first submitter and stays with them, so that a stranger
-- cannot take a name and leave the honest holder of that history unable to anchor it.
CREATE TABLE IF NOT EXISTS logs (
  log              TEXT    PRIMARY KEY,
  token_fp         TEXT    NOT NULL,
  created_at       TEXT    NOT NULL,
  count            INTEGER NOT NULL,
  last_sequence_to INTEGER NOT NULL
);

-- Every refused submission, kept. Someone asking this service to witness a second
-- version of a history they have already anchored is the event the whole product is
-- about, and an answer that is only sent back to the asker is an event nobody can see.
CREATE TABLE IF NOT EXISTS conflicts (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  log                 TEXT    NOT NULL,
  root                TEXT    NOT NULL,
  tree_size           INTEGER NOT NULL,
  sequence_from       INTEGER NOT NULL,
  sequence_to         INTEGER NOT NULL,
  offered_at          TEXT    NOT NULL,
  reason              TEXT    NOT NULL,
  held_checkpoint_id  TEXT,
  token_fp            TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS conflicts_log ON conflicts (log, offered_at);
