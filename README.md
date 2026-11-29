# Saferoxa - Secure Document Management System


Saferoxa is a Flask and SQLite web app for storing and sharing confidential documents.
Every file is encrypted with its own AES-256-GCM key before it is written to disk, access is
checked on the server for every request, and security-relevant actions go into a
tamper-evident audit log.

## Features

- Registration and login with Argon2id password hashing and lockout after 5 wrong attempts
- Upload, download, replace and delete documents; each file and file name is encrypted
- Per-user X25519 key pairs; document keys are wrapped separately for every authorised user
- Document roles (owner, editor, viewer) plus system roles (admin, user)
- Sharing by username with an optional expiry; revoking access rotates the document key
- Integrity check on download (SHA-256 hash + AES-GCM tag)
- Append-only audit log with an HMAC hash chain and an external anchor file
- Admins manage accounts and remove documents but hold no keys, so they cannot read content

## Setup (Windows PowerShell)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. If activation is blocked, run
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or skip activation and use
`.\venv\Scripts\python.exe app.py`.

On Linux/macOS use `source venv/bin/activate` instead of the activate line.

The `instance/` folder (database, encrypted files, secret keys) is created on first run and is
not part of this repository.

## Make a user an administrator

Admin rights are granted out-of-band, not through the web interface:

```powershell
flask --app app make-admin <username>
```

## Tests and attack scenarios

```powershell
python -m pytest -v        # 34 unit tests
python attack_demo.py      # the 7 assignment attack scenarios, on a temporary copy of the app
flask --app app audit-verify   # check the audit chain from the command line
```

`attack_demo.py` writes its results to `evidence/`. All tests use made-up accounts and data;
no real secrets are stored in this repository.

## Project layout

| Path | Purpose |
|---|---|
| `app.py` | App setup, login, registration, security headers |
| `crypto_utils.py` | Argon2id, Scrypt, AES-256-GCM, X25519 key wrapping |
| `documents.py` | Upload, download, replace, share, revoke, delete |
| `access.py` | `authorize()` - the single permission check for every document route |
| `admin.py` | Admin pages and the audit viewer |
| `audit.py` | HMAC-chained audit log and its verifier |
| `keystore.py` | Unlocked private keys, kept only in server memory for 30 minutes |
| `db.py` | SQLite schema and append-only triggers |
| `tamper.py` | Small script used in the audit-tampering demonstration |
| `templates/`, `static/` | Interface |
| `tests/` | pytest unit tests |
| `screenshots/` | Demonstration screenshots used in the report |

## Screenshots

See the `screenshots/` folder. For example:

- `fig02` - documents page after login
- `fig03` - account lockout after five wrong passwords
- `fig11`, `fig12` - the storage folder holds only unreadable `.bin` files
- `fig14` - a file modified on disk is refused on download
- `fig16`-`fig19` - sharing, revoking, and the revoked user getting 404
- `fig23` - the audit page detecting tampering

## Known limitations

All encryption runs on the server, so it briefly sees plaintext. There is no password change or
recovery and no second login factor. Revoking access cannot take back a copy already downloaded.
The audit log detects tampering but cannot prevent it. HTTPS is not enforced when running locally.
