import hashlib, io, os, re, time, uuid
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import (Blueprint, abort, current_app, flash, g, redirect, render_template,
                   request, send_file, session, url_for)

import audit
import crypto_utils as cu
import db, keystore
from access import PERMISSIONS, authorize
from auth_utils import login_required

bp = Blueprint("documents", __name__)

class IntegrityError(Exception):
    pass

# ------------------------------------------------------------------ helpers
def _path(doc_id):
    return os.path.join(current_app.config["STORAGE_DIR"], doc_id + ".bin")

def _clean_name(name):
    name = os.path.basename(name.replace("\\", "/"))
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()
    return (name or "unnamed")[:200]

STORED_NAME_RE = re.compile(r"^[0-9a-f]{32}\.bin(\.tmp)?$", re.IGNORECASE)

def _is_stored_ciphertext(filename, data):
    """True if the upload is one of our own encrypted storage files (instance/storage/*.bin).
    Re-uploading one can never reveal the original, but it is almost always a mistake or a
    sign that someone copied the storage folder, so it is refused and logged."""
    if STORED_NAME_RE.fullmatch(os.path.basename(filename.replace("\\", "/"))):
        return True                                       # named like <doc_id>.bin
    digest = hashlib.sha256(data).hexdigest()             # renamed copy of a current file
    return db.get_db().execute("SELECT 1 FROM documents WHERE ciphertext_sha256 = ?",
                               (digest,)).fetchone() is not None

def _reject_ciphertext(back, doc_id=None):
    audit.log("ciphertext_upload", "denied", doc_id=doc_id,
              detail="upload of an encrypted storage file refused")
    flash("This is an encrypted Saferoxa storage file (.bin). It cannot be opened or "
          "re-uploaded. Upload the original document instead.", "error")
    return back

def _aad(doc_id):
    return doc_id.encode()

def _aad_name(doc_id):
    return doc_id.encode() + b":name"

def _fmt(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")

def _open_dek(doc):
    """Unwrap the document key using THIS user's private key (from server memory)."""
    row = db.get_db().execute(
        "SELECT wrapped_dek FROM doc_keys WHERE doc_id = ? AND user_id = ?",
        (doc["id"], g.user["id"])).fetchone()
    if row is None:
        abort(404)
    priv = keystore.get(session.get("sid", ""))
    if priv is None:
        abort(401)
    return cu.unwrap_key(priv, row["wrapped_dek"], _aad(doc["id"]))

def _encrypt(doc_id, dek, plain):
    nonce = os.urandom(12)
    return nonce + AESGCM(dek).encrypt(nonce, plain, _aad(doc_id))

def _encrypt_name(doc_id, dek, name):
    nonce = os.urandom(12)
    return nonce + AESGCM(dek).encrypt(nonce, name.encode(), _aad_name(doc_id))

def _decrypt_name(dek, doc):
    blob = doc["enc_name"]
    return AESGCM(dek).decrypt(blob[:12], blob[12:], _aad_name(doc["id"])).decode()

def _load_plain(doc, dek):
    """Read + verify (hash, then GCM tag) + decrypt. Raises IntegrityError."""
    try:
        with open(_path(doc["id"]), "rb") as fh:
            blob = fh.read()
    except FileNotFoundError:
        raise IntegrityError("The stored file is missing.")
    if hashlib.sha256(blob).hexdigest() != doc["ciphertext_sha256"]:
        raise IntegrityError("INTEGRITY FAILURE: the stored file was modified outside the application.")
    try:
        return AESGCM(dek).decrypt(blob[:12], blob[12:], _aad(doc["id"]))
    except InvalidTag:
        raise IntegrityError("INTEGRITY FAILURE: authentication tag mismatch (data was tampered with).")

def _write_tmp(doc_id, blob):
    tmp = _path(doc_id) + ".tmp"
    with open(tmp, "wb") as f:
        f.write(blob)
    return tmp

def purge_document(doc_id):
    conn = db.get_db()
    conn.execute("DELETE FROM acl WHERE doc_id = ?", (doc_id,))
    conn.execute("DELETE FROM doc_keys WHERE doc_id = ?", (doc_id,))
    conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
    conn.commit()
    try:
        os.remove(_path(doc_id))
    except FileNotFoundError:
        pass

def list_documents():
    uid = g.user["id"]
    rows = db.get_db().execute(
        "SELECT d.*, k.wrapped_dek, u.username AS owner_name, a.role AS acl_role"
        " FROM documents d"
        " JOIN doc_keys k ON k.doc_id = d.id AND k.user_id = :uid"
        " JOIN users u ON u.id = d.owner_id"
        " LEFT JOIN acl a ON a.doc_id = d.id AND a.user_id = :uid"
        " WHERE d.owner_id = :uid OR (a.user_id IS NOT NULL"
        "       AND (a.expires_at IS NULL OR a.expires_at > :now))"
        " ORDER BY d.created_at DESC", {"uid": uid, "now": time.time()}).fetchall()
    priv = keystore.get(session.get("sid", ""))
    out = []
    for r in rows:
        try:
            dek = cu.unwrap_key(priv, r["wrapped_dek"], _aad(r["id"]))
            name = _decrypt_name(dek, r)
        except Exception:
            name = "[unreadable]"
        owner = r["owner_id"] == uid
        out.append({"id": r["id"], "name": name, "size": r["size"], "when": _fmt(r["created_at"]),
                    "role": "owner" if owner else r["acl_role"], "owner": r["owner_name"]})
    return out

# ------------------------------------------------------------------- routes
@bp.route("/upload", methods=["POST"])
@login_required
def upload():
    f = request.files.get("file")
    if f is None or not f.filename:
        flash("Choose a file first.", "error")
        return redirect(url_for("dashboard"))
    data = f.read()
    if not data:
        flash("That file is empty.", "error")
        return redirect(url_for("dashboard"))
    if _is_stored_ciphertext(f.filename, data):
        return _reject_ciphertext(redirect(url_for("dashboard")))
    doc_id = uuid.uuid4().hex
    dek = cu.new_dek()
    blob = _encrypt(doc_id, dek, data)
    enc_name = _encrypt_name(doc_id, dek, _clean_name(f.filename))
    wrapped = cu.wrap_key(g.user["public_key"], dek, _aad(doc_id))
    path = _path(doc_id)
    with open(path, "xb") as out:
        out.write(blob)
    try:
        conn = db.get_db()
        conn.execute("INSERT INTO documents (id, owner_id, enc_name, size,"
                     " ciphertext_sha256, created_at) VALUES (?,?,?,?,?,?)",
                     (doc_id, g.user["id"], enc_name, len(data),
                      hashlib.sha256(blob).hexdigest(), time.time()))
        conn.execute("INSERT INTO doc_keys (doc_id, user_id, wrapped_dek) VALUES (?,?,?)",
                     (doc_id, g.user["id"], wrapped))
        conn.commit()
    except Exception:
        os.remove(path)
        raise
    audit.log("upload", doc_id=doc_id, detail=f"bytes={len(data)}")
    flash("Document encrypted and stored.", "ok")
    return redirect(url_for("dashboard"))

@bp.route("/documents/<doc_id>")
@login_required
def view(doc_id):
    doc, role = authorize(g.user, doc_id, "read")
    name = _decrypt_name(_open_dek(doc), doc)
    grants = []
    if role == "owner":
        for r in db.get_db().execute(
                "SELECT a.user_id, u.username, a.role, a.expires_at FROM acl a"
                " JOIN users u ON u.id = a.user_id WHERE a.doc_id = ? ORDER BY u.username",
                (doc_id,)):
            exp = r["expires_at"]
            grants.append({"user_id": r["user_id"], "username": r["username"], "role": r["role"],
                           "expires": _fmt(exp) if exp else "never",
                           "expired": bool(exp and exp < time.time())})
    return render_template("document.html", doc_id=doc_id, name=name, role=role,
                           version=doc["version"], size=doc["size"], grants=grants,
                           can_edit="edit" in PERMISSIONS[role])

@bp.route("/documents/<doc_id>/download")
@login_required
def download(doc_id):
    doc, _role = authorize(g.user, doc_id, "read")
    dek = _open_dek(doc)
    try:
        plain = _load_plain(doc, dek)
        name = _decrypt_name(dek, doc)
    except (IntegrityError, InvalidTag) as e:
        audit.log("integrity_failure", "fail", doc_id=doc_id, detail="download")
        flash(str(e) or "INTEGRITY FAILURE", "error")
        return redirect(url_for("dashboard"))
    audit.log("download", doc_id=doc_id, detail=f"role={_role}")
    return send_file(io.BytesIO(plain), as_attachment=True, download_name=name,
                     mimetype="application/octet-stream")

@bp.route("/documents/<doc_id>/replace", methods=["POST"])
@login_required
def replace(doc_id):
    doc, _role = authorize(g.user, doc_id, "edit")        # owner or editor
    f = request.files.get("file")
    data = f.read() if f else b""
    if not data:
        flash("Choose a non-empty file.", "error")
        return redirect(url_for("documents.view", doc_id=doc_id))
    if _is_stored_ciphertext(f.filename, data):
        return _reject_ciphertext(redirect(url_for("documents.view", doc_id=doc_id)), doc_id)
    dek = _open_dek(doc)
    blob = _encrypt(doc_id, dek, data)                    # same DEK, fresh random nonce
    tmp = _write_tmp(doc_id, blob)
    conn = db.get_db()
    try:
        conn.execute("UPDATE documents SET size=?, ciphertext_sha256=?, version=version+1"
                     " WHERE id=?", (len(data), hashlib.sha256(blob).hexdigest(), doc_id))
        os.replace(tmp, _path(doc_id))
        conn.commit()
    except Exception:
        conn.rollback()
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    audit.log("replace", doc_id=doc_id, detail=f"bytes={len(data)}")
    flash("Content replaced (new version).", "ok")
    return redirect(url_for("documents.view", doc_id=doc_id))

@bp.route("/documents/<doc_id>/share", methods=["POST"])
@login_required
def share(doc_id):
    doc, _role = authorize(g.user, doc_id, "share")       # owner only
    back = redirect(url_for("documents.view", doc_id=doc_id))
    username = request.form.get("username", "").strip()
    perm = request.form.get("role", "")
    hours_raw = request.form.get("expires_hours", "").strip()
    if perm not in ("editor", "viewer"):
        flash("Choose editor or viewer.", "error"); return back
    hours = None
    if hours_raw:
        if not hours_raw.isdigit() or not (1 <= int(hours_raw) <= 8760):
            flash("Expiry must be 1-8760 hours.", "error"); return back
        hours = int(hours_raw)
    conn = db.get_db()
    target = conn.execute("SELECT id, public_key, disabled FROM users WHERE username = ?",
                          (username,)).fetchone()
    if target is None or target["disabled"]:
        flash("No such active user.", "error"); return back
    if target["id"] == g.user["id"]:
        flash("You already own this document.", "error"); return back
    # Cryptographic grant: wrap the DEK for the recipient. Without this row the
    # recipient could never decrypt, whatever the ACL says.
    wrapped = cu.wrap_key(target["public_key"], _open_dek(doc), _aad(doc_id))
    expires = time.time() + hours * 3600 if hours else None
    conn.execute("INSERT OR REPLACE INTO doc_keys (doc_id, user_id, wrapped_dek) VALUES (?,?,?)",
                 (doc_id, target["id"], wrapped))
    conn.execute("INSERT OR REPLACE INTO acl (doc_id, user_id, role, granted_by, created_at,"
                 " expires_at) VALUES (?,?,?,?,?,?)",
                 (doc_id, target["id"], perm, g.user["id"], time.time(), expires))
    conn.commit()
    audit.log("share", doc_id=doc_id, detail=f"to={username} role={perm} expires_hours={hours}")
    flash(f"Shared with {username} as {perm}.", "ok")
    return back

@bp.route("/documents/<doc_id>/revoke/<int:user_id>", methods=["POST"])
@login_required
def revoke(doc_id, user_id):
    """Revoke = delete the grant AND rotate the document key (re-encrypt with a new
    DEK, re-wrapped only for the remaining users)."""
    doc, _role = authorize(g.user, doc_id, "share")
    back = redirect(url_for("documents.view", doc_id=doc_id))
    conn = db.get_db()
    if conn.execute("SELECT 1 FROM acl WHERE doc_id=? AND user_id=?", (doc_id, user_id)).fetchone() is None:
        flash("That user has no access to revoke.", "error"); return back
    old_dek = _open_dek(doc)
    try:
        plain = _load_plain(doc, old_dek)
        name = _decrypt_name(old_dek, doc)
    except (IntegrityError, InvalidTag) as e:
        audit.log("integrity_failure", "fail", doc_id=doc_id, detail="revoke")
        flash(str(e) or "INTEGRITY FAILURE", "error"); return back
    new_dek = cu.new_dek()
    blob = _encrypt(doc_id, new_dek, plain)
    tmp = _write_tmp(doc_id, blob)
    try:
        conn.execute("DELETE FROM acl WHERE doc_id=? AND user_id=?", (doc_id, user_id))
        conn.execute("DELETE FROM doc_keys WHERE doc_id=? AND user_id=?", (doc_id, user_id))
        keep = conn.execute(
            "SELECT id, public_key FROM users WHERE id = ? OR id IN"
            " (SELECT user_id FROM acl WHERE doc_id = ?)", (doc["owner_id"], doc_id)).fetchall()
        for u in keep:                                    # re-wrap new DEK for everyone left
            conn.execute("INSERT OR REPLACE INTO doc_keys (doc_id, user_id, wrapped_dek)"
                         " VALUES (?,?,?)", (doc_id, u["id"], cu.wrap_key(u["public_key"], new_dek, _aad(doc_id))))
        conn.execute("UPDATE documents SET enc_name=?, ciphertext_sha256=?, version=version+1"
                     " WHERE id=?", (_encrypt_name(doc_id, new_dek, name),
                                     hashlib.sha256(blob).hexdigest(), doc_id))
        os.replace(tmp, _path(doc_id))
        conn.commit()
    except Exception:
        conn.rollback()
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    audit.log("revoke", doc_id=doc_id, detail=f"target_user_id={user_id} key_rotated=yes")
    flash("Access revoked and document key rotated.", "ok")
    return back

@bp.route("/documents/<doc_id>/delete", methods=["POST"])
@login_required
def delete(doc_id):
    doc, _role = authorize(g.user, doc_id, "delete")      # owner only
    purge_document(doc["id"])
    audit.log("delete", doc_id=doc["id"])
    flash("Document deleted.", "ok")
    return redirect(url_for("dashboard"))
