"""Single choke point for document authorization (deny by default).

Model: RBAC for system roles (admin / user) + DAC per document (owner grants
editor / viewer). Every document route calls authorize() BEFORE doing any work.

  role     read  edit  share(manage ACL)  delete
  owner     Y     Y          Y              Y
  editor    Y     Y          -              -
  viewer    Y     -          -              -
  admin     -     -          -         admin_delete only (cannot read content)

Responses:  no access at all -> 404 (existence is not revealed)
            has access, action not allowed -> 403 (privilege misuse)
Every refusal is written to the audit log."""
import re, time
from flask import abort
import audit, db

DOC_ID_RE = re.compile(r"^[0-9a-f]{32}$")

PERMISSIONS = {
    "owner":  {"read", "edit", "share", "delete"},
    "editor": {"read", "edit"},
    "viewer": {"read"},
}

def role_for(user, doc):
    if doc["owner_id"] == user["id"]:
        return "owner"
    row = db.get_db().execute(
        "SELECT role, expires_at FROM acl WHERE doc_id = ? AND user_id = ?",
        (doc["id"], user["id"])).fetchone()
    if row and (row["expires_at"] is None or row["expires_at"] > time.time()):
        return row["role"]
    return None

def _deny(user, doc_id, action, code, why):
    safe_id = doc_id if DOC_ID_RE.fullmatch(doc_id) else None   # never log raw attacker input
    audit.log("access_denied", "denied", doc_id=safe_id, user=user,
              detail=f"action={action} http={code} reason={why}")
    abort(code)

def authorize(user, doc_id, action):
    """Returns (doc, role) or aborts. Never trust IDs from the client."""
    if not DOC_ID_RE.fullmatch(doc_id):
        _deny(user, doc_id, action, 404, "malformed id")
    doc = db.get_db().execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if doc is None:
        _deny(user, doc_id, action, 404, "no such document")
    if action == "admin_delete" and user["role"] == "admin":
        return doc, "admin"
    role = role_for(user, doc)
    if role is None:
        _deny(user, doc_id, action, 404, "no permission")
    if action not in PERMISSIONS[role]:
        _deny(user, doc_id, action, 403, f"role {role} lacks permission")
    return doc, role
