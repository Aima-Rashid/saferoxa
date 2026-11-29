"""Database helpers. SQLite is used for simplicity; all queries are parameterised
(never string-formatted) to prevent SQL injection."""
import sqlite3
from flask import g, current_app

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  username            TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash       TEXT NOT NULL,            -- Argon2id (salted, includes params)
  role                TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
  public_key          BLOB NOT NULL,            -- X25519 public key (not secret)
  kek_salt            BLOB NOT NULL,            -- salt for password -> key-encryption-key
  wrapped_private_key BLOB NOT NULL,            -- X25519 private key, AES-GCM encrypted
  failed_attempts     INTEGER NOT NULL DEFAULT 0,
  locked_until        REAL NOT NULL DEFAULT 0,
  created_at          REAL NOT NULL,
  disabled            INTEGER NOT NULL DEFAULT 0
);

-- Metadata only. The document content lives, encrypted, in instance/storage/<id>.bin
CREATE TABLE IF NOT EXISTS documents (
  id                TEXT PRIMARY KEY,           -- random UUID (unguessable, but NOT the protection)
  owner_id          INTEGER NOT NULL REFERENCES users(id),
  enc_name          BLOB NOT NULL,              -- original filename, AES-GCM encrypted
  size              INTEGER NOT NULL,           -- plaintext size in bytes (visible metadata)
  ciphertext_sha256 TEXT NOT NULL,              -- hash of the stored file, checked on download
  version           INTEGER NOT NULL DEFAULT 1,
  created_at        REAL NOT NULL
);

-- One row per user who may decrypt a document: the document key (DEK) wrapped
-- with THAT user's public key. No row = that user cannot decrypt, even if they
-- can read the file.
CREATE TABLE IF NOT EXISTS doc_keys (
  doc_id      TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  user_id     INTEGER NOT NULL REFERENCES users(id),
  wrapped_dek BLOB NOT NULL,
  PRIMARY KEY (doc_id, user_id)
);

-- Who (besides the owner) may access a document, and with which role.
CREATE TABLE IF NOT EXISTS acl (
  doc_id     TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
  user_id    INTEGER NOT NULL REFERENCES users(id),
  role       TEXT NOT NULL CHECK(role IN ('editor','viewer')),
  granted_by INTEGER NOT NULL REFERENCES users(id),
  created_at REAL NOT NULL,
  expires_at REAL,                              -- NULL = never expires
  PRIMARY KEY (doc_id, user_id)
);
-- Append-only, hash-chained audit trail (see audit.py)
CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         INTEGER NOT NULL,                  -- ms since epoch
  user_id    INTEGER,
  username   TEXT,
  action     TEXT NOT NULL,
  doc_id     TEXT,
  ip         TEXT,
  outcome    TEXT NOT NULL,                     -- ok | fail | denied
  detail     TEXT NOT NULL DEFAULT '',
  prev_hash  TEXT NOT NULL UNIQUE,
  entry_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()

def init_db():
    conn = get_db()
    conn.executescript(SCHEMA)
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(users)")]
    if "disabled" not in cols:                    # upgrade databases from Step 1/2
        conn.execute("ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")
    conn.commit()
