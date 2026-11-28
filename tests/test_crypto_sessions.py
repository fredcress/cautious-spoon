import pytest

from filigrane import crypto
from filigrane.sessions import LoginLimiter, SessionStore
from filigrane.store import UserError, UserStore, Vault

from .conftest import PASSPHRASE


def test_roundtrip_and_binding():
    key = crypto.new_key()
    blob = crypto.encrypt(key, b"hello", b"index")
    assert crypto.decrypt(key, blob, b"index") == b"hello"
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(key, blob, b"log")  # wrong context
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(crypto.new_key(), blob, b"index")  # wrong key
    tampered = bytearray(blob)
    tampered[-1] ^= 1
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(key, bytes(tampered), b"index")


def test_wipe():
    key = crypto.new_key()
    crypto.wipe(key)
    assert key == bytearray(32)


def test_user_lifecycle(cfg):
    users = UserStore(cfg)
    recovery = users.create_user("fred", PASSPHRASE)
    with pytest.raises(UserError):
        users.create_user("fred", PASSPHRASE)
    with pytest.raises(UserError):
        users.create_user("bob", "short")
    assert users.unlock("fred", "wrong passphrase!!") is None
    assert users.unlock("nobody", PASSPHRASE) is None
    uid, key = users.unlock("FRED", PASSPHRASE)
    Vault(cfg, uid, key).add_document(b"data", {"label": "x"})

    users.change_passphrase("fred", key, "a brand new passphrase")
    assert users.unlock("fred", PASSPHRASE) is None
    uid2, key2 = users.unlock("fred", "a brand new passphrase")
    assert key2 == key and uid2 == uid  # same vault key, only re-wrapped

    users.reset_with_recovery("fred", recovery.lower().replace("-", " "), "recovered passphrase 1")
    _, key3 = users.unlock("fred", "recovered passphrase 1")
    assert key3 == key
    with pytest.raises(UserError):
        users.reset_with_recovery("fred", "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", "whatever whatever")


def test_session_idle_timeout_wipes_key():
    now = [1000.0]
    store = SessionStore(idle_timeout=600, max_age=3600, clock=lambda: now[0])
    key = crypto.new_key()
    s = store.create("fred", "0" * 16, key)
    now[0] += 599
    assert store.get(s.token) is s  # activity extends the session
    now[0] += 599
    assert store.get(s.token) is s
    now[0] += 601
    assert store.get(s.token) is None
    assert key == bytearray(32)


def test_session_sweep_and_max_age():
    now = [0.0]
    store = SessionStore(idle_timeout=600, max_age=1000, clock=lambda: now[0])
    key = crypto.new_key()
    s = store.create("fred", "0" * 16, key)
    for _ in range(4):
        now[0] += 300
        store.get(s.token)
    assert store.get(s.token) is None  # 1200 s > max_age despite activity
    k2 = crypto.new_key()
    store.create("fred", "0" * 16, k2)
    now[0] += 700
    assert store.sweep() == 1 and k2 == bytearray(32)


def test_login_limiter_backoff():
    now = [0.0]
    lim = LoginLimiter(clock=lambda: now[0])
    for _ in range(4):
        lim.record_failure("fred", "1.2.3.4")
    assert lim.retry_after("fred", "1.2.3.4") == 0
    lim.record_failure("fred", "1.2.3.4")
    assert lim.retry_after("fred", "1.2.3.4") == 30
    lim.record_failure("fred", "1.2.3.4")
    assert lim.retry_after("fred", "1.2.3.4") == 60
    # Other usernames from a different IP are unaffected.
    assert lim.retry_after("alice", "5.6.7.8") == 0
    now[0] += 61
    assert lim.retry_after("fred", "1.2.3.4") == 0
    lim.record_success("fred", "1.2.3.4")
    assert lim.retry_after("fred", "1.2.3.4") == 0
