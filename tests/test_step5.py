import hashlib, io, sqlite3
import pytest
import audit, db
from app import create_app

@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "WTF_CSRF_ENABLED": False,
                       "DATABASE": str(tmp_path / "t.sqlite"),
                       "STORAGE_DIR": str(tmp_path / "storage"),
                       "AUDIT_HEAD_FILE": str(tmp_path / "head.txt")})

PW = "correct-horse-1"

def con(app):
    return sqlite3.connect(app.config["DATABASE"])

def user(app, name):
    c = app.test_client()
    c.post("/register", data={"username": name, "password": PW, "confirm": PW})
    c.post("/login", data={"username": name, "password": PW})
    return c

def make_admin(app, name):
    x = con(app); x.execute("UPDATE users SET role='admin' WHERE username=?", (name,)); x.commit()

def upload(c, name="secret-plan.txt"):
    c.post("/upload", data={"file": (io.BytesIO(b"hello"), name)}, content_type="multipart/form-data")

def doc_id(app):
    return con(app).execute("SELECT id FROM documents").fetchone()[0]

def check(app):
    with app.app_context():
        return audit.verify(db.get_db(), app.config["AUDIT_KEY"], app.config["AUDIT_HEAD_FILE"])

def actions(app):
    return [r[0] for r in con(app).execute("SELECT action FROM audit_log ORDER BY id")]

def test_security_events_are_recorded(app):
    a = user(app, "alice"); user(app, "bob"); upload(a); d = doc_id(app)
    a.post(f"/documents/{d}/share", data={"username": "bob", "role": "viewer"})
    a.get(f"/documents/{d}/download")
    app.test_client().post("/login", data={"username": "alice", "password": "wrong-pass-123"})
    a.post(f"/documents/{d}/delete")
    got = actions(app)
    for want in ["register", "login", "upload", "share", "download", "delete"]:
        assert want in got
    assert con(app).execute("SELECT COUNT(*) FROM audit_log WHERE action='login' AND outcome='fail'").fetchone()[0] == 1

def test_denied_access_is_recorded(app):
    a = user(app, "alice"); b = user(app, "bob"); upload(a)
    b.get(f"/documents/{doc_id(app)}/download")
    r = con(app).execute("SELECT username, outcome FROM audit_log WHERE action='access_denied'").fetchone()
    assert r == ("bob", "denied")

def test_no_secrets_in_log(app):
    a = user(app, "alice"); upload(a, name="secret-plan.txt")
    dump = repr(con(app).execute("SELECT * FROM audit_log").fetchall())
    assert PW not in dump and "secret-plan" not in dump and "hello" not in dump

def test_chain_valid_after_normal_use(app):
    a = user(app, "alice"); upload(a)
    ok, msg, n = check(app)
    assert ok and n >= 3

def test_update_and_delete_blocked_by_triggers(app):
    user(app, "alice"); x = con(app)
    with pytest.raises(sqlite3.DatabaseError):
        x.execute("UPDATE audit_log SET outcome='ok'")
    with pytest.raises(sqlite3.DatabaseError):
        x.execute("DELETE FROM audit_log")

def test_edit_detected_even_if_trigger_dropped(app):
    user(app, "alice"); x = con(app)
    x.execute("DROP TRIGGER audit_no_update"); x.execute("UPDATE audit_log SET username='nobody' WHERE id=1"); x.commit()
    ok, msg, _ = check(app)
    assert not ok and "modified" in msg

def test_deleted_middle_entry_detected(app):
    a = user(app, "alice"); upload(a); x = con(app)
    x.execute("DROP TRIGGER audit_no_delete"); x.execute("DELETE FROM audit_log WHERE id=2"); x.commit()
    ok, msg, _ = check(app)
    assert not ok and "Chain broken" in msg

def test_truncated_tail_detected_by_anchor(app):
    a = user(app, "alice"); upload(a); x = con(app)
    last = x.execute("SELECT MAX(id) FROM audit_log").fetchone()[0]
    x.execute("DROP TRIGGER audit_no_delete"); x.execute("DELETE FROM audit_log WHERE id=?", (last,)); x.commit()
    ok, msg, _ = check(app)
    assert not ok and "truncated" in msg

def test_forged_chain_without_key_detected(app):
    user(app, "alice"); x = con(app)
    x.execute("DROP TRIGGER audit_no_update")
    x.execute("UPDATE audit_log SET username='nobody' WHERE id=1")
    row = x.execute("SELECT * FROM audit_log WHERE id=1").fetchone()
    fake = hashlib.sha256(repr(row[1:9]).encode()).hexdigest()     # attacker has no HMAC key
    x.execute("UPDATE audit_log SET entry_hash=? WHERE id=1", (fake,)); x.commit()
    assert not check(app)[0]

def test_only_admin_can_view_log(app):
    a = user(app, "alice"); root = user(app, "root"); make_admin(app, "root")
    assert a.get("/admin/audit").status_code == 403
    page = root.get("/admin/audit")
    assert page.status_code == 200 and b"Integrity check passed" in page.data
    assert "privilege_denied" in actions(app)

def test_suspicious_activity_flagged(app):
    a = user(app, "alice"); b = user(app, "bob"); upload(a); d = doc_id(app)
    for _ in range(3):
        b.get(f"/documents/{d}/download")
    root = user(app, "root"); make_admin(app, "root")
    assert b"bob: 3 denied" in root.get("/admin/audit").data
