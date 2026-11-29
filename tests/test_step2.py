import glob, hashlib, io, os, sqlite3
import pytest
from app import create_app

SECRET = b"TOPSECRET-payroll-data-12345"

@pytest.fixture
def app(tmp_path):
    return create_app({"TESTING": True, "WTF_CSRF_ENABLED": False,
                       "DATABASE": str(tmp_path / "t.sqlite"),
                       "STORAGE_DIR": str(tmp_path / "storage")})

def new_user(app, name):
    c = app.test_client()
    pw = "correct-horse-1"
    c.post("/register", data={"username": name, "password": pw, "confirm": pw})
    c.post("/login", data={"username": name, "password": pw})
    return c

def upload(c, data=SECRET, name="payroll.txt"):
    return c.post("/upload", data={"file": (io.BytesIO(data), name)},
                  content_type="multipart/form-data", follow_redirects=True)

def doc_id(app):
    con = sqlite3.connect(app.config["DATABASE"])
    return con.execute("SELECT id FROM documents").fetchone()[0]

def files(app):
    return glob.glob(os.path.join(app.config["STORAGE_DIR"], "*.bin"))

def test_roundtrip(app):
    c = new_user(app, "alice")
    assert b"payroll.txt" in upload(c).data
    r = c.get(f"/documents/{doc_id(app)}/download")
    assert r.status_code == 200 and r.data == SECRET

def test_storage_holds_only_ciphertext(app):
    c = new_user(app, "alice"); upload(c)
    raw = open(files(app)[0], "rb").read()
    assert SECRET not in raw and b"payroll" not in raw
    db_bytes = open(app.config["DATABASE"], "rb").read()
    assert b"payroll.txt" not in db_bytes          # filename is encrypted too

def test_tampered_file_detected(app):
    c = new_user(app, "alice"); upload(c)
    p = files(app)[0]; b = bytearray(open(p, "rb").read()); b[20] ^= 1
    open(p, "wb").write(bytes(b))
    r = c.get(f"/documents/{doc_id(app)}/download", follow_redirects=True)
    assert b"INTEGRITY FAILURE" in r.data and SECRET not in r.data

def test_tamper_plus_forged_hash_still_detected_by_gcm(app):
    c = new_user(app, "alice"); upload(c)
    p = files(app)[0]; b = bytearray(open(p, "rb").read()); b[20] ^= 1
    open(p, "wb").write(bytes(b))
    con = sqlite3.connect(app.config["DATABASE"])
    con.execute("UPDATE documents SET ciphertext_sha256=?", (hashlib.sha256(bytes(b)).hexdigest(),))
    con.commit()
    r = c.get(f"/documents/{doc_id(app)}/download", follow_redirects=True)
    assert b"authentication tag mismatch" in r.data

def test_other_user_cannot_download_or_delete(app):
    a = new_user(app, "alice"); upload(a); d = doc_id(app)
    m = new_user(app, "mallory")
    assert m.get(f"/documents/{d}/download").status_code == 404
    assert m.post(f"/documents/{d}/delete").status_code == 404
    assert len(files(app)) == 1

def test_bad_identifier_rejected(app):
    c = new_user(app, "alice")
    assert c.get("/documents/not-a-valid-id/download").status_code == 404
    assert c.get("/documents/..%2f..%2fetc%2fpasswd/download").status_code == 404

def test_delete_removes_file(app):
    c = new_user(app, "alice"); upload(c)
    c.post(f"/documents/{doc_id(app)}/delete")
    assert files(app) == []

def test_upload_requires_login(app):
    r = app.test_client().post("/upload", data={"file": (io.BytesIO(b"x"), "a.txt")},
                               content_type="multipart/form-data")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
