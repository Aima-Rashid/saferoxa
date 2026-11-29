import pytest
from app import create_app
import crypto_utils as cu

@pytest.fixture
def client(tmp_path):
    app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False,
                      "DATABASE": str(tmp_path / "t.sqlite")})
    return app.test_client()

def reg(c, u="alice", p="correct-horse-1"):
    return c.post("/register", data={"username": u, "password": p, "confirm": p},
                  follow_redirects=True)

def login(c, u="alice", p="correct-horse-1"):
    return c.post("/login", data={"username": u, "password": p}, follow_redirects=True)

def test_register_login_dashboard(client):
    assert b"Account created" in reg(client).data
    assert b"Welcome" in login(client).data

def test_dashboard_requires_login(client):
    r = client.get("/dashboard")
    assert r.status_code == 302 and "/login" in r.headers["Location"]

def test_wrong_password_generic_message(client):
    reg(client)
    assert b"Invalid username or password" in login(client, p="wrong-wrong-1").data
    assert b"Invalid username or password" in login(client, u="nobody").data

def test_lockout_after_5_failures(client):
    reg(client)
    for _ in range(5):
        login(client, p="bad-password-1")
    assert b"Too many failed attempts" in login(client).data   # even correct pw is refused

def test_weak_password_rejected(client):
    assert b"Password must be" in reg(client, p="short").data

def test_private_key_roundtrip_and_wrong_password():
    pub, salt, wrapped = cu.generate_user_keys("my-password-123")
    cu.unlock_private_key("my-password-123", salt, wrapped)
    with pytest.raises(Exception):
        cu.unlock_private_key("wrong-password", salt, wrapped)
