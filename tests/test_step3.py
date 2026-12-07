import io, sqlite3, time
import pytest
from app import create_app

SECRET = b"TOPSECRET-contract-v1"

@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "WTF_CSRF_ENABLED": False,
                       "DATABASE": str(tmp_path / "t.sqlite"),
                       "STORAGE_DIR": str(tmp_path / "storage")})

def con(app):
    return sqlite3.connect(app.config["DATABASE"])

def new_user(app, name):
    c = app.test_client(); pw = "correct-horse-1"
    c.post("/register", data={"username": name, "password": pw, "confirm": pw})
    c.post("/login", data={"username": name, "password": pw})
    return c

def uid(app, name):
    return con(app).execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()[0]

def upload(c, data=SECRET, name="contract.txt"):
    c.post("/upload", data={"file": (io.BytesIO(data), name)}, content_type="multipart/form-data")

def doc_id(app):
    return con(app).execute("SELECT id FROM documents").fetchone()[0]

def share(c, d, user, role, hours=""):
    return c.post(f"/documents/{d}/share", data={"username": user, "role": role, "expires_hours": hours})

def replace(c, d, data):
    return c.post(f"/documents/{d}/replace", data={"file": (io.BytesIO(data), "x.txt")},
                  content_type="multipart/form-data")

def blob(app, d):
    return open(f"{app.config['STORAGE_DIR']}/{d}.bin", "rb").read()

def setup3(app):
    a = new_user(app, "alice"); b = new_user(app, "bob"); c = new_user(app, "carol")
    upload(a); return a, b, c, doc_id(app)

def test_no_permission_gets_404(app):
    a, b, c, d = setup3(app)
    assert b.get(f"/documents/{d}").status_code == 404
    assert b.get(f"/documents/{d}/download").status_code == 404

def test_viewer_can_read_but_nothing_else(app):
    a, b, c, d = setup3(app); share(a, d, "bob", "viewer")
    assert b.get(f"/documents/{d}/download").data == SECRET
    assert replace(b, d, b"evil").status_code == 403
    assert share(b, d, "carol", "viewer").status_code == 403
    assert b.post(f"/documents/{d}/delete").status_code == 403
    assert a.get(f"/documents/{d}/download").data == SECRET      # unchanged

def test_editor_can_replace_not_share_or_delete(app):
    a, b, c, d = setup3(app); share(a, d, "bob", "editor")
    replace(b, d, b"new-version")
    assert a.get(f"/documents/{d}/download").data == b"new-version"
    assert con(app).execute("SELECT version FROM documents").fetchone()[0] == 2
    assert share(b, d, "carol", "viewer").status_code == 403
    assert b.post(f"/documents/{d}/delete").status_code == 403

def test_revoke_blocks_access_and_rotates_key(app):
    a, b, c, d = setup3(app); share(a, d, "bob", "editor"); share(a, d, "carol", "viewer")
    before = blob(app, d)
    a.post(f"/documents/{d}/revoke/{uid(app, 'bob')}")
    assert b.get(f"/documents/{d}/download").status_code == 404
    assert con(app).execute("SELECT COUNT(*) FROM doc_keys WHERE user_id=?", (uid(app, "bob"),)).fetchone()[0] == 0
    assert blob(app, d) != before                                  # re-encrypted with a new DEK
    assert c.get(f"/documents/{d}/download").data == SECRET         # remaining users unaffected
    assert a.get(f"/documents/{d}/download").data == SECRET

def test_expired_grant_denied(app):
    a, b, c, d = setup3(app); share(a, d, "bob", "viewer", hours="1")
    assert b.get(f"/documents/{d}/download").status_code == 200
    con_ = con(app); con_.execute("UPDATE acl SET expires_at=?", (time.time() - 5,)); con_.commit()
    assert b.get(f"/documents/{d}/download").status_code == 404

def test_share_with_unknown_user_fails(app):
    a, b, c, d = setup3(app)
    assert b"No such active user" in a.post(f"/documents/{d}/share",
        data={"username": "ghost", "role": "viewer"}, follow_redirects=True).data

def test_admin_cannot_read_but_can_moderate(app):
    a, b, c, d = setup3(app); root = new_user(app, "root")
    x = con(app); x.execute("UPDATE users SET role='admin' WHERE username='root'"); x.commit()
    assert root.get(f"/documents/{d}/download").status_code == 404
    page = root.get("/admin/").data
    assert b"alice" in page and b"contract.txt" not in page         # metadata only
    root.post(f"/admin/documents/{d}/delete")
    assert con(app).execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 0

def test_non_admin_blocked_from_admin(app):
    a, b, c, d = setup3(app)
    assert a.get("/admin/").status_code == 403
    assert a.post(f"/admin/documents/{d}/delete").status_code == 403
    assert a.post("/admin/users/2/toggle").status_code == 403

def test_disabled_user_loses_session_and_cannot_login(app):
    a, b, c, d = setup3(app); root = new_user(app, "root")
    x = con(app); x.execute("UPDATE users SET role='admin' WHERE username='root'"); x.commit()
    root.post(f"/admin/users/{uid(app, 'bob')}/toggle")
    assert b.get("/dashboard").status_code == 302                    # session killed
    r = app.test_client().post("/login", data={"username": "bob", "password": "correct-horse-1"},
                               follow_redirects=True)
    assert b"Invalid username or password" in r.data

def test_stored_ciphertext_reupload_is_refused(app):
    a, b, c, d = setup3(app)
    stolen = blob(app, d)
    upload(b, data=stolen, name=f"{d}.bin")                  # copied straight from storage/
    upload(b, data=stolen, name="report.pdf")                # same bytes, renamed
    replace(a, d, stolen)                                    # also refused on replace
    assert con(app).execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 1
    assert a.get(f"/documents/{d}/download").data == SECRET
    assert con(app).execute("SELECT COUNT(*) FROM audit_log WHERE action='ciphertext_upload'"
                            " AND outcome='denied'").fetchone()[0] == 3

def test_normal_binary_upload_still_allowed(app):
    a = new_user(app, "alice")
    upload(a, data=bytes(range(256)) * 4, name="photo.jpg")
    assert con(app).execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 1
