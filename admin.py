"""Admin = account administration + moderation + audit review. By design an admin has
NO wrapped document keys: they can see that a document exists (id, owner, size) but
never its name or content."""
import time
from functools import wraps
from datetime import datetime
from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for
import audit, db
from access import authorize
from documents import purge_document

bp = Blueprint("admin", __name__, url_prefix="/admin")

def admin_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if g.user is None:
            return redirect(url_for("login"))
        if g.user["role"] != "admin":
            audit.log("privilege_denied", "denied", detail=f"path={request.path[:80]}")
            abort(403)                       # server-side check, not just a hidden link
        return view(*a, **kw)
    return wrapped

def _fmt(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")

@bp.route("/")
@admin_required
def panel():
    conn = db.get_db()
    users = conn.execute("SELECT id, username, role, disabled, created_at FROM users ORDER BY id").fetchall()
    docs = conn.execute(
        "SELECT d.id, u.username AS owner, d.size, d.version, d.created_at FROM documents d"
        " JOIN users u ON u.id = d.owner_id ORDER BY d.created_at DESC").fetchall()
    return render_template("admin.html", users=users,
                           docs=[dict(r, when=_fmt(r["created_at"])) for r in docs])

@bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@admin_required
def toggle_user(user_id):
    if user_id == g.user["id"]:
        flash("You cannot disable your own account.", "error")
    else:
        conn = db.get_db()
        conn.execute("UPDATE users SET disabled = 1 - disabled WHERE id = ?", (user_id,))
        conn.commit()
        row = conn.execute("SELECT disabled FROM users WHERE id = ?", (user_id,)).fetchone()
        audit.log("user_disabled" if row and row["disabled"] else "user_enabled",
                  detail=f"target_user_id={user_id}")
        flash("User updated.", "ok")
    return redirect(url_for("admin.panel"))

@bp.route("/documents/<doc_id>/delete", methods=["POST"])
@admin_required
def delete_document(doc_id):
    doc, _ = authorize(g.user, doc_id, "admin_delete")
    purge_document(doc["id"])
    audit.log("admin_delete", doc_id=doc["id"], detail=f"owner_id={doc['owner_id']}")
    flash("Document removed by administrator.", "ok")
    return redirect(url_for("admin.panel"))

@bp.route("/audit")
@admin_required
def audit_view():
    conn = db.get_db()
    ok, msg, count = audit.verify(conn, current_app.config["AUDIT_KEY"],
                                  current_app.config.get("AUDIT_HEAD_FILE"))
    where, params = [], []
    f_user = request.args.get("user", "").strip()
    f_action = request.args.get("action", "").strip()
    f_outcome = request.args.get("outcome", "").strip()
    if f_user:
        where.append("username = ?"); params.append(f_user)
    if f_action:
        where.append("action = ?"); params.append(f_action)
    if f_outcome:
        where.append("outcome = ?"); params.append(f_outcome)
    sql = "SELECT * FROM audit_log" + (" WHERE " + " AND ".join(where) if where else "") \
          + " ORDER BY id DESC LIMIT 200"
    rows = [dict(r, when=datetime.fromtimestamp(r["ts"] / 1000).strftime("%Y-%m-%d %H:%M:%S"))
            for r in conn.execute(sql, params)]

    since = int((time.time() - 24 * 3600) * 1000)          # simple suspicious-activity flags (24 h)
    flags = []
    for r in conn.execute("SELECT username, COUNT(*) c FROM audit_log WHERE action='access_denied'"
                          " AND ts > ? GROUP BY username HAVING c >= 3", (since,)):
        flags.append(f"{r['username']}: {r['c']} denied access attempts in 24 h (possible ID guessing)")
    for r in conn.execute("SELECT username, COUNT(*) c FROM audit_log WHERE action='login'"
                          " AND outcome != 'ok' AND ts > ? GROUP BY username HAVING c >= 3", (since,)):
        flags.append(f"{r['username']}: {r['c']} failed logins in 24 h (possible password guessing)")
    for r in conn.execute("SELECT COUNT(*) c FROM audit_log WHERE action='integrity_failure' AND ts > ?", (since,)):
        if r["c"]:
            flags.append(f"{r['c']} integrity failure(s) in 24 h (stored data modified outside the app)")
    for r in conn.execute("SELECT username, COUNT(*) c FROM audit_log WHERE action='privilege_denied'"
                          " AND ts > ? GROUP BY username", (since,)):
        flags.append(f"{r['username']}: {r['c']} attempt(s) to reach admin functions")
    audit.log("audit_view")
    return render_template("admin_audit.html", rows=rows, chain_ok=ok, chain_msg=msg, count=count,
                           flags=flags, f_user=f_user, f_action=f_action, f_outcome=f_outcome)
