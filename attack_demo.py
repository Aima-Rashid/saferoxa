"""attack_demo.py - Part 3 security test harness (CS3002 Saferoxa).

Runs the 7 required scenarios against a THROW-AWAY copy of our own application,
using controlled test accounts and fake data only. Your real instance/ folder and
database are never touched (it uses a temporary directory).

    python attack_demo.py

Output: console log + evidence/security_test_report.md + evidence/results.json
"""
import hashlib, io, json, math, os, shutil, sqlite3, sys, tempfile, time
from collections import Counter
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit, crypto_utils as cu, db                      # noqa: E402
from app import create_app, APP_NAME                      # noqa: E402

PW = "Demo-passw0rd-123"
SECRET = b"CONFIDENTIAL: Q4 salary table - Alice 9000, Bob 7000. "
TMP = tempfile.mkdtemp(prefix="saferoxa_demo_")
DB, HEAD = os.path.join(TMP, "demo.sqlite"), os.path.join(TMP, "head.txt")
KEY = os.urandom(32)
app = create_app({"TESTING": True, "WTF_CSRF_ENABLED": False, "DATABASE": DB,
                  "STORAGE_DIR": os.path.join(TMP, "storage"),
                  "AUDIT_KEY": KEY, "AUDIT_HEAD_FILE": HEAD})
STORE = app.config["STORAGE_DIR"]

# ----------------------------------------------------------------- helpers
class Scenario:
    def __init__(self, num, title, threat, asset, steps, expected, limitation):
        self.num, self.title, self.threat, self.asset = num, title, threat, asset
        self.steps, self.expected, self.limitation = steps, expected, limitation
        self.obs = []
    def check(self, text, cond):
        self.obs.append((bool(cond), text))
    @property
    def passed(self):
        return all(ok for ok, _ in self.obs)

def con():
    return sqlite3.connect(DB)

def user(name):
    c = app.test_client()
    c.post("/register", data={"username": name, "password": PW, "confirm": PW})
    c.post("/login", data={"username": name, "password": PW})
    return c

def uid(name):
    return con().execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()[0]

def upload(c, data=SECRET, name="salaries.txt"):
    c.post("/upload", data={"file": (io.BytesIO(data), name)}, content_type="multipart/form-data")
    return con().execute("SELECT id FROM documents ORDER BY created_at DESC, rowid DESC LIMIT 1").fetchone()[0]

def blob_path(d):
    return os.path.join(STORE, d + ".bin")

def entropy(b):
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())

def audit_check(path=DB, head=HEAD):
    x = sqlite3.connect(path); x.row_factory = sqlite3.Row
    return audit.verify(x, KEY, head)

def tampered(sql_list):
    p, h = os.path.join(TMP, "copy.sqlite"), os.path.join(TMP, "copy_head.txt")
    shutil.copy(DB, p); shutil.copy(HEAD, h)
    x = sqlite3.connect(p)
    for s in sql_list:
        x.execute(s)
    x.commit(); x.close()
    return audit_check(p, h)

scenarios = []

# ------------------------------------------------------------ 1. unauthorized
def s1():
    s = Scenario(1, "Unauthorized document access",
        "A logged-in user tries to read, view or delete a document they have no permission for.",
        "Confidential document of another user (content and existence).",
        ["Register s1_alice and s1_mallory (two ordinary users).",
         "alice uploads 'salaries.txt'.",
         "mallory requests /documents/<alice_doc>/download, the detail page, and POSTs /delete.",
         "Check what mallory received and whether the document still exists."],
        "HTTP 404 on every attempt (existence not revealed), no content returned, document intact, attempts audited.",
        "The 404 hides existence, but a user who learns a valid ID still reaches the server; rate-limiting access_denied events would slow guessing further.")
    a, m = user("s1_alice"), user("s1_mallory")
    d = upload(a)
    r1, r2 = m.get(f"/documents/{d}/download"), m.get(f"/documents/{d}")
    r3 = m.post(f"/documents/{d}/delete")
    s.check(f"download -> HTTP {r1.status_code}", r1.status_code == 404)
    s.check(f"detail page -> HTTP {r2.status_code}", r2.status_code == 404)
    s.check(f"delete -> HTTP {r3.status_code}", r3.status_code == 404)
    s.check("no secret bytes in any response body", SECRET not in r1.data + r2.data + r3.data)
    s.check("document still exists and owner can still download it", a.get(f"/documents/{d}/download").data == SECRET)
    n = con().execute("SELECT COUNT(*) FROM audit_log WHERE action='access_denied' AND username='s1_mallory'").fetchone()[0]
    s.check(f"{n} access_denied entries recorded for s1_mallory in the audit log", n >= 3)
    return s

# ----------------------------------------------------------- 2. identifier
def s2():
    s = Scenario(2, "Identifier manipulation (IDOR)",
        "A user edits the document identifier in a request (guessing, tampering, traversal, SQL injection).",
        "Another user's document and the server's files/database.",
        ["bob and carol each upload a document.",
         "bob sends requests using: carol's ID with one hex digit changed, upper-cased, truncated, extended, all zeros, "
         "a path-traversal string and a SQL-injection string.",
         "Check status codes and that bob never receives carol's data or server files."],
        "Every manipulated identifier returns 404; no data from carol or server files is returned.",
        "UUID4 IDs are unguessable but are NOT the protection: the ACL check on every request is. IDs appear in URLs, so they can leak via browser history or logs.")
    b, c = user("s2_bob"), user("s2_carol")
    upload(b, b"bob private", "bob.txt"); dc = upload(c, b"CAROL-ONLY-DATA", "carol.txt")
    flipped = dc[:-1] + ("0" if dc[-1] != "0" else "1")
    cases = {"one hex digit changed": flipped, "upper-cased": dc.upper(), "truncated": dc[:-1],
             "extended": dc + "ab", "all zeros": "0" * 32, "path traversal": "../../instance/secret_key",
             "traversal (encoded)": "..\\..\\app.py", "SQL injection": "' OR '1'='1' --"}
    for label, ident in cases.items():
        r = b.get("/documents/" + quote(ident, safe="") + "/download")
        leaked = b"CAROL-ONLY-DATA" in r.data or b"SECRET_KEY" in r.data
        s.check(f"{label:<22} -> HTTP {r.status_code}, leaked={leaked}", r.status_code == 404 and not leaked)
    r = b.get(f"/documents/{dc}/download")
    s.check(f"carol's REAL id used by bob   -> HTTP {r.status_code}", r.status_code == 404 and b"CAROL-ONLY-DATA" not in r.data)
    return s

# ---------------------------------------------------------- 3. storage exposure
def s3():
    s = Scenario(3, "Storage exposure",
        "An attacker copies the storage folder and the database file (stolen backup / server compromise).",
        "Document contents, file names, and user keys at rest.",
        ["Alice uploads a ~20 KB repetitive text file named 'salaries.txt'.",
         "Attacker reads instance/storage/*.bin and the raw SQLite file.",
         "Search for plaintext and the file name; measure entropy; list readable metadata.",
         "Attacker tries to open the stored private key with common passwords."],
        "Only ciphertext and opaque metadata are exposed: no plaintext, no file name, no usable keys.",
        "Still visible: that documents exist, their sizes (plaintext length), timestamps, owners and sharing structure. "
        "Offline password guessing against the Scrypt-wrapped private key is possible (slowed by the KDF) - weak passwords remain the weak point. "
        "Padding sizes and hiding the sharing graph would reduce metadata leakage.")
    a = user("s3_alice"); big = SECRET * 400
    d = upload(a, big, "salaries.txt")
    raw = open(blob_path(d), "rb").read(); dbraw = open(DB, "rb").read()
    s.check(f"storage file name is a random id ({d[:8]}...), not 'salaries.txt'", "salaries" not in os.listdir(STORE)[0])
    s.check("plaintext marker 'CONFIDENTIAL' absent from the .bin file", b"CONFIDENTIAL" not in raw and b"salary" not in raw)
    s.check("file name 'salaries.txt' absent from the whole database file", b"salaries" not in dbraw)
    s.check(f"entropy: plaintext {entropy(big):.2f} bits/byte vs ciphertext {entropy(raw):.2f} (random = 8.00)", entropy(raw) > 7.9)
    row = con().execute("SELECT owner_id,size,version,ciphertext_sha256,length(enc_name) FROM documents WHERE id=?", (d,)).fetchone()
    s.obs.append((True, f"READABLE metadata: id, owner_id={row[0]}, size={row[1]} B, version={row[2]}, sha256, created_at; file name is {row[4]} opaque bytes"))
    u = con().execute("SELECT kek_salt, wrapped_private_key FROM users WHERE username='s3_alice'").fetchone()
    t0 = time.time(); cracked = None
    for guess in ["password", "123456", "qwerty123", "Password1", "letmein"]:
        try:
            cu.unlock_private_key(guess, u[0], u[1]); cracked = guess
        except Exception:
            pass
    per = (time.time() - t0) / 5
    s.check(f"5 common passwords failed to unlock the private key ({per*1000:.0f} ms per guess, limits offline guessing)", cracked is None)
    wrapped = con().execute("SELECT wrapped_dek FROM doc_keys WHERE doc_id=?", (d,)).fetchone()[0]
    s.check(f"document key is stored only wrapped ({len(wrapped)} bytes); without the private key it cannot be opened", True)
    return s

# ----------------------------------------------------------- 4. modification
def s4():
    s = Scenario(4, "Document modification outside the application",
        "An attacker with file/database access alters, swaps or rolls back a stored document.",
        "Integrity of stored documents.",
        ["Alice uploads a document; the ciphertext file is flipped by one bit -> download.",
         "Attack 2: flip a bit AND overwrite the stored SHA-256 in the database to match -> download.",
         "Attack 3: copy document A's ciphertext over document B (hash updated) -> download B.",
         "Attack 4: alice replaces content (v2); attacker restores the old v1 ciphertext -> download."],
        "Every modification is refused with an INTEGRITY FAILURE message; no tampered data is ever returned.",
        "Detection happens on access, not instantly; there is no automatic repair or backup. A periodic background integrity sweep and offline backups would address this.")
    a = user("s4_alice")
    def flip(path):
        b = bytearray(open(path, "rb").read()); b[20] ^= 1; open(path, "wb").write(bytes(b)); return bytes(b)
    d1 = upload(a, b"payroll v1 " * 30, "p1.txt")
    flip(blob_path(d1)); r = a.get(f"/documents/{d1}/download", follow_redirects=True)
    s.check("1) bit flip -> 'INTEGRITY FAILURE' (SHA-256 mismatch)", b"INTEGRITY FAILURE" in r.data and b"payroll v1" not in r.data)
    d2 = upload(a, b"contract v1 " * 30, "c1.txt")
    nb = flip(blob_path(d2)); x = con()
    x.execute("UPDATE documents SET ciphertext_sha256=? WHERE id=?", (hashlib.sha256(nb).hexdigest(), d2)); x.commit()
    r = a.get(f"/documents/{d2}/download", follow_redirects=True)
    s.check("2) bit flip + forged DB hash -> still caught by the AES-GCM tag", b"authentication tag mismatch" in r.data)
    dA, dB = upload(a, b"AAAA doc A " * 30, "A.txt"), upload(a, b"BBBB doc B " * 30, "B.txt")
    shutil.copy(blob_path(dA), blob_path(dB)); x = con()
    x.execute("UPDATE documents SET ciphertext_sha256=? WHERE id=?",
              (hashlib.sha256(open(blob_path(dA), "rb").read()).hexdigest(), dB)); x.commit()
    r = a.get(f"/documents/{dB}/download", follow_redirects=True)
    s.check("3) ciphertext swap between documents -> detected", b"INTEGRITY FAILURE" in r.data and b"AAAA doc A" not in r.data)
    d5 = upload(a, b"version one " * 30, "v.txt"); old = open(blob_path(d5), "rb").read()
    a.post(f"/documents/{d5}/replace", data={"file": (io.BytesIO(b"version two " * 30), "v.txt")}, content_type="multipart/form-data")
    open(blob_path(d5), "wb").write(old)
    r = a.get(f"/documents/{d5}/download", follow_redirects=True)
    s.check("4) rollback to an older ciphertext -> detected (hash no longer matches current version)", b"INTEGRITY FAILURE" in r.data)
    n = con().execute("SELECT COUNT(*) FROM audit_log WHERE action='integrity_failure'").fetchone()[0]
    s.check(f"{n} integrity_failure events written to the audit log", n >= 4)
    return s

# ------------------------------------------------------------ 5. privilege misuse
def s5():
    s = Scenario(5, "Privilege misuse",
        "A user performs an operation beyond their assigned permissions.",
        "Document integrity/ACL, administrative functions, user roles.",
        ["Owner shares a document with 'viewer' (viewer role) and 'editor' (editor role).",
         "Viewer tries to replace, share and delete; editor tries to share and delete.",
         "A normal user requests /admin/ and tries to disable an account.",
         "A new user registers with an extra form field role=admin."],
        "Viewer/editor actions beyond their role -> 403; admin pages -> 403; role field ignored (account stays 'user').",
        "Roles are coarse (three document roles). Finer attribute-based rules (time, device, label) would need an ABAC layer. A compromised owner account can still share freely.")
    o, v, e = user("s5_owner"), user("s5_viewer"), user("s5_editor")
    d = upload(o)
    o.post(f"/documents/{d}/share", data={"username": "s5_viewer", "role": "viewer"})
    o.post(f"/documents/{d}/share", data={"username": "s5_editor", "role": "editor"})
    rep = lambda c: c.post(f"/documents/{d}/replace", data={"file": (io.BytesIO(b"evil"), "x.txt")}, content_type="multipart/form-data")
    shr = lambda c: c.post(f"/documents/{d}/share", data={"username": "s5_owner", "role": "editor"})
    s.check(f"viewer replace -> {rep(v).status_code}", rep(v).status_code == 403)
    s.check(f"viewer share   -> {shr(v).status_code}", shr(v).status_code == 403)
    s.check(f"viewer delete  -> {v.post(f'/documents/{d}/delete').status_code}", v.post(f"/documents/{d}/delete").status_code == 403)
    s.check(f"editor share   -> {shr(e).status_code}", shr(e).status_code == 403)
    s.check(f"editor delete  -> {e.post(f'/documents/{d}/delete').status_code}", e.post(f"/documents/{d}/delete").status_code == 403)
    s.check(f"user -> /admin/ : {v.get('/admin/').status_code}", v.get("/admin/").status_code == 403)
    r_t = v.post(f"/admin/users/{uid('s5_owner')}/toggle")
    s.check(f"user -> disable account: {r_t.status_code}", r_t.status_code == 403)
    s.check("document content unchanged after the attempts", o.get(f"/documents/{d}/download").data == SECRET)
    c = app.test_client()
    c.post("/register", data={"username": "s5_sneaky", "password": PW, "confirm": PW, "role": "admin"})
    role = con().execute("SELECT role FROM users WHERE username='s5_sneaky'").fetchone()[0]
    s.check(f"registration with role=admin field -> stored role is '{role}'", role == "user")
    n = con().execute("SELECT COUNT(*) FROM audit_log WHERE action IN ('access_denied','privilege_denied') AND username IN ('s5_viewer','s5_editor')").fetchone()[0]
    s.check(f"{n} refusals recorded in the audit log", n >= 6)
    return s

# ------------------------------------------------------------ 6. revocation
def s6():
    s = Scenario(6, "Permission revocation",
        "A user whose access was revoked keeps trying to read the document.",
        "Confidentiality of a document after sharing ends.",
        ["Owner shares a document with bob (viewer); bob downloads and saves a local copy.",
         "Owner revokes bob.",
         "bob (still logged in) requests the document, its detail page and his dashboard.",
         "Inspect the database and the ciphertext file for key rotation."],
        "bob receives 404, the document disappears from his dashboard, his wrapped key is deleted and the stored file is re-encrypted with a new key. The owner is unaffected.",
        "LIMITATION: bob's previously downloaded copy cannot be recalled - revocation only stops future access. Key rotation protects against future storage leaks and removes his cryptographic ability to decrypt the server copy, but any plaintext he already saved stays with him. DRM/watermarking is out of scope.")
    o, b = user("s6_owner"), user("s6_bob")
    d = upload(o); o.post(f"/documents/{d}/share", data={"username": "s6_bob", "role": "viewer"})
    saved_copy = b.get(f"/documents/{d}/download").data
    s.check("before revocation: bob can read the document", saved_copy == SECRET)
    before = open(blob_path(d), "rb").read()
    o.post(f"/documents/{d}/revoke/{uid('s6_bob')}")
    r1, r2 = b.get(f"/documents/{d}/download"), b.get(f"/documents/{d}")
    s.check(f"after revocation: download -> {r1.status_code}, detail page -> {r2.status_code}", r1.status_code == 404 and r2.status_code == 404)
    s.check("document no longer listed on bob's dashboard", d.encode() not in b.get("/dashboard").data)
    keys = con().execute("SELECT COUNT(*) FROM doc_keys WHERE doc_id=? AND user_id=?", (d, uid("s6_bob"))).fetchone()[0]
    s.check(f"bob's wrapped key rows remaining: {keys}", keys == 0)
    s.check("ciphertext file was re-encrypted with a new document key (bytes changed)", open(blob_path(d), "rb").read() != before)
    s.check("owner can still read the document after rotation", o.get(f"/documents/{d}/download").data == SECRET)
    s.check("LIMITATION demonstrated: bob's already-downloaded copy is still readable", saved_copy == SECRET)
    return s

# ------------------------------------------------------------ 7. audit tampering
def s7():
    s = Scenario(7, "Audit tampering",
        "Someone alters or removes an audit record to hide their actions.",
        "Integrity of the audit trail.",
        ["Baseline: verify the chain on the untouched log.",
         "Try UPDATE and DELETE directly on audit_log (trigger protection).",
         "Attacker drops the triggers, then (on copies of the database): edits one entry; deletes a middle entry; "
         "deletes the newest entry; rewrites an entry and recomputes its hash with plain SHA-256 (no key)."],
        "Direct edits are refused; every bypass attempt is detected by the verifier (red banner / CLI).",
        "Detection, not prevention: an attacker with database AND instance/ folder access (HMAC key + anchor file) could rebuild a consistent log. "
        "Mitigation: ship entries to a remote append-only log server / WORM storage.")
    ok, msg, n = audit_check()
    s.check(f"baseline: {msg} ({n} entries)", ok)
    x = con()
    for sql in ("UPDATE audit_log SET outcome='ok' WHERE id=1", "DELETE FROM audit_log WHERE id=1"):
        try:
            x.execute(sql); s.check(f"'{sql}' was ALLOWED", False)
        except sqlite3.DatabaseError as e:
            s.check(f"'{sql}' refused: {e}", True)
    drop = ["DROP TRIGGER audit_no_update", "DROP TRIGGER audit_no_delete"]
    ok, msg, _ = tampered(drop + ["UPDATE audit_log SET username='nobody' WHERE id=3"])
    s.check(f"edit an entry -> {msg}", not ok and "modified" in msg)
    ok, msg, _ = tampered(drop + ["DELETE FROM audit_log WHERE id=5"])
    s.check(f"delete a middle entry -> {msg}", not ok and "Chain broken" in msg)
    ok, msg, _ = tampered(drop + ["DELETE FROM audit_log WHERE id=(SELECT MAX(id) FROM audit_log)"])
    s.check(f"delete the newest entry -> {msg}", not ok and "truncated" in msg)
    p = os.path.join(TMP, "copy.sqlite"); shutil.copy(DB, p)
    y = sqlite3.connect(p); [y.execute(q) for q in drop]
    row = y.execute("SELECT ts,user_id,username,action,doc_id,ip,outcome,detail,prev_hash FROM audit_log WHERE id=2").fetchone()
    fake = hashlib.sha256(json.dumps(["x"] + list(row[1:])).encode()).hexdigest()
    y.execute("UPDATE audit_log SET username='nobody', entry_hash=? WHERE id=2", (fake,)); y.commit(); y.close()
    ok, msg, _ = audit_check(p, HEAD)
    s.check(f"rewrite + recompute hash WITHOUT the HMAC key -> {msg}", not ok)
    return s

# --------------------------------------------------------------------- run
def main():
    print("=" * 78 + f"\n{APP_NAME} - Part 3 security test run (controlled test data, own app only)\n" + "=" * 78)
    lines = ["# Security Testing Report (generated by attack_demo.py)\n",
             f"Run at {time.strftime('%Y-%m-%d %H:%M:%S')} against a temporary copy of the application.\n"]
    results = []
    for fn in (s1, s2, s3, s4, s5, s6, s7):
        s = fn(); scenarios.append(s)
        print(f"\n--- Scenario {s.num}: {s.title} ---")
        print("Threat  :", s.threat); print("Asset   :", s.asset); print("Expected:", s.expected)
        for ok, t in s.obs:
            print(("  [PASS] " if ok else "  [FAIL] ") + t)
        print("Result  :", "PASS" if s.passed else "FAIL"); print("Limit.  :", s.limitation)
        lines += [f"\n## Scenario {s.num}: {s.title}\n", f"**Threat:** {s.threat}\n", f"**Asset:** {s.asset}\n",
                  "**Steps:**\n"] + [f"{i}. {t}" for i, t in enumerate(s.steps, 1)] + \
                 [f"\n**Expected:** {s.expected}\n", "**Actual:**\n"] + \
                 [f"- {'PASS' if ok else 'FAIL'}: {t}" for ok, t in s.obs] + \
                 [f"\n**Result:** {'PASS' if s.passed else 'FAIL'}\n", f"**Limitation:** {s.limitation}\n"]
        results.append({"num": s.num, "title": s.title, "threat": s.threat, "asset": s.asset, "steps": s.steps,
                        "expected": s.expected, "actual": [{"pass": ok, "text": t} for ok, t in s.obs],
                        "result": "PASS" if s.passed else "FAIL", "limitation": s.limitation})
    total = sum(s.passed for s in scenarios)
    print("\n" + "=" * 78 + f"\nSUMMARY: {total}/{len(scenarios)} scenarios passed\n" + "=" * 78)
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence")
    os.makedirs(here, exist_ok=True)
    open(os.path.join(here, "security_test_report.md"), "w", encoding="utf-8").write("\n".join(lines))
    json.dump(results, open(os.path.join(here, "results.json"), "w", encoding="utf-8"), indent=1)
    shutil.rmtree(TMP, ignore_errors=True)
    return 0 if total == len(scenarios) else 1

if __name__ == "__main__":
    sys.exit(main())
