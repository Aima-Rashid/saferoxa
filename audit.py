"""Tamper-evident audit log.

Each entry is chained to the previous one with HMAC-SHA256:
    entry_hash = HMAC(audit_key, canonical(entry fields + prev_hash))
* Editing or deleting a middle entry breaks the chain.
* Because it is a keyed MAC (key lives in instance/audit_key, NOT in the database), an
  attacker who only has the database file cannot recompute a valid chain.
* The newest (id, hash) is also written to instance/audit_head.txt (an external anchor),
  which lets verification detect deletion of the most recent entries.
* SQLite triggers refuse UPDATE/DELETE, so normal application code cannot alter rows.
Never logged: passwords, keys, file contents, file names."""
import hashlib, hmac, json, os, secrets, sqlite3, time
from flask import current_app, g, has_request_context, request
import db

GENESIS = "0" * 64

def load_or_create_key(path):
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(secrets.token_bytes(32))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    with open(path, "rb") as f:
        return f.read()

def _mac(key, ts, user_id, username, action, doc_id, ip, outcome, detail, prev):
    data = json.dumps([ts, user_id, username, action, doc_id, ip, outcome, detail, prev],
                      separators=(",", ":")).encode()
    return hmac.new(key, data, hashlib.sha256).hexdigest()

def _write_head(entry_id, entry_hash):
    path = current_app.config.get("AUDIT_HEAD_FILE")
    if path:
        with open(path, "w") as f:
            f.write(f"{entry_id} {entry_hash}")

def log(action, outcome="ok", doc_id=None, detail="", user=None, user_id=None, username=None):
    """Append one entry. Identity defaults to the logged-in user."""
    try:
        if user is None and user_id is None and username is None \
                and has_request_context() and g.get("user") is not None:
            user = g.user
        if user is not None:
            user_id, username = user["id"], user["username"]
        ip = request.remote_addr if has_request_context() else None
        conn = db.get_db()
        key = current_app.config["AUDIT_KEY"]
        for _ in range(5):                       # retry if two writers raced (UNIQUE prev_hash)
            row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["entry_hash"] if row else GENESIS
            ts = int(time.time() * 1000)
            h = _mac(key, ts, user_id, username, action, doc_id, ip, outcome, detail, prev)
            try:
                cur = conn.execute(
                    "INSERT INTO audit_log (ts, user_id, username, action, doc_id, ip, outcome,"
                    " detail, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (ts, user_id, username, action, doc_id, ip, outcome, detail, prev, h))
                conn.commit()
                _write_head(cur.lastrowid, h)
                return
            except sqlite3.IntegrityError:
                conn.rollback()
        raise RuntimeError("could not append audit entry")
    except Exception:                            # never break the user's request because of logging
        current_app.logger.exception("audit logging failed")

def verify(conn, key, head_file=None):
    """Returns (ok, message, entry_count)."""
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    prev = GENESIS
    for r in rows:
        if r["prev_hash"] != prev:
            return False, f"Chain broken at entry #{r['id']}: an earlier entry was removed or replaced.", len(rows)
        expect = _mac(key, r["ts"], r["user_id"], r["username"], r["action"], r["doc_id"],
                      r["ip"], r["outcome"], r["detail"], r["prev_hash"])
        if not hmac.compare_digest(expect, r["entry_hash"]):
            return False, f"Entry #{r['id']} was modified (MAC mismatch).", len(rows)
        prev = r["entry_hash"]
    if head_file and os.path.exists(head_file):
        try:
            hid, hh = open(head_file).read().split()
            anchor = conn.execute("SELECT entry_hash FROM audit_log WHERE id = ?", (int(hid),)).fetchone()
        except ValueError:
            return False, "External anchor file is corrupted.", len(rows)
        if anchor is None or anchor["entry_hash"] != hh:
            return False, "Log was truncated or replaced: it does not match the external anchor.", len(rows)
    return True, "Chain intact: every entry verified.", len(rows)
