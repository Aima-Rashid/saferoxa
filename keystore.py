"""Server-side, in-memory cache of unlocked private keys.
The private key is unlocked once at login (using the password) and kept ONLY in RAM,
indexed by a random session id. It is never written to disk and never sent to the
browser. It disappears on logout, after the TTL, or when the server restarts."""
import threading, time

TTL_SECONDS = 30 * 60
_store = {}
_lock = threading.Lock()

def put(sid, key):
    now = time.time()
    with _lock:
        for k in [k for k, (_, exp) in _store.items() if exp < now]:
            del _store[k]
        _store[sid] = (key, now + TTL_SECONDS)

def get(sid):
    with _lock:
        item = _store.get(sid)
        if item is None or item[1] < time.time():
            _store.pop(sid, None)
            return None
        return item[0]

def drop(sid):
    with _lock:
        _store.pop(sid, None)

def expires_at(sid):
    """Unix time when this session's unlocked key expires (None if not unlocked).
    Only the timestamp leaves this module, never the key itself."""
    with _lock:
        item = _store.get(sid)
        return item[1] if item else None
