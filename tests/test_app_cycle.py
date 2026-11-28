"""End-to-end: user → upload → masks → generate → one-off → log, then scan the data dir."""

import hashlib
import re

import pytest
from fastapi.testclient import TestClient

from filigrane.app import create_app
from filigrane.store import UserStore

from .conftest import MARKER, PASSPHRASE, csrf_from, make_jpeg, make_pdf, pymupdf

RECIPIENT = "Acme Lettings Zq9Recipient"
PURPOSE = "Tenancy Xk4Purpose"
FILENAME = "passport_scan_Yw2Name.pdf"


@pytest.fixture
def client(cfg):
    UserStore(cfg).create_user("fred", PASSPHRASE)
    with TestClient(create_app(cfg), base_url="http://testserver") as c:
        yield c


def login(c) -> str:
    r = c.post("/unlock", data={"username": "fred", "passphrase": PASSPHRASE}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/library"
    return csrf_from(c.get("/library").text)


def test_requires_unlock(client):
    r = client.get("/library", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/unlock")


def test_csrf_and_origin_enforced(client):
    csrf = login(client)
    r = client.post("/settings", data={"csrf": "nope"})
    assert r.status_code == 403
    r = client.post("/settings", data={"csrf": csrf}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_browser_like_origin_headers(client):
    """What real browsers send: the tests above had no Origin header at all, which hid a
    lockout behind Referrer-Policy: no-referrer (browsers then send Origin: null)."""
    assert client.get("/unlock").headers["referrer-policy"] == "same-origin"
    creds = {"username": "fred", "passphrase": PASSPHRASE}
    ok = client.post("/unlock", data=creds, headers={"Origin": "http://testserver"}, follow_redirects=False)
    assert ok.status_code == 303
    ok = client.post("/unlock", data=creds, follow_redirects=False,
                     headers={"Origin": "null", "Referer": "http://testserver/unlock"})
    assert ok.status_code == 303
    for bad in ({"Origin": "null"}, {"Origin": "https://evil.example"},
                {"Origin": "null", "Referer": "https://evil.example/x"}):
        assert client.post("/unlock", data=creds, headers=bad).status_code == 403, bad


def test_rate_limit(client):
    for _ in range(5):
        assert client.post("/unlock", data={"username": "fred", "passphrase": "wrong one!!!"}).status_code == 401
    r = client.post("/unlock", data={"username": "fred", "passphrase": PASSPHRASE})
    assert r.status_code == 429  # even the right passphrase waits out the lockout


def test_full_cycle_leaves_only_ciphertext(client, cfg):
    csrf = login(client)

    # Upload
    r = client.post("/documents", data={"csrf": csrf, "type": "passport", "owner": "Fred", "label": "",
                                        "issue_date": "2021-03-01", "expiry_date": "2031-03-01"},
                    files={"file": (FILENAME, make_pdf(2), "application/pdf")}, follow_redirects=False)
    assert r.status_code == 303
    doc_id = r.headers["location"].rsplit("/", 1)[1]
    r = client.post("/documents", data={"csrf": csrf, "type": "proof_of_address"},
                    files={"file": ("bill.jpg", make_jpeg(), "image/jpeg")}, follow_redirects=False)
    jpg_id = r.headers["location"].rsplit("/", 1)[1]
    assert client.get(f"/documents/{doc_id}").status_code == 200
    assert client.get(f"/documents/{doc_id}/pages/1").headers["content-type"] == "image/jpeg"
    assert client.get(f"/documents/{doc_id}/pages/9").status_code == 404

    # Masks (JSON + header token)
    r = client.post(f"/documents/{doc_id}/masks", json={"page": 0, "rects": [[0.6, 0.1, 0.9, 0.3]]},
                    headers={"X-CSRF-Token": csrf})
    assert r.json() == {"ok": True, "count": 1}

    gen = {"csrf": csrf, "doc": [doc_id, jpg_id], "recipient": RECIPIENT, "purpose": PURPOSE,
           "valid_until": "2026-12-31", "template": "0", "mode": "minimal", "wm_opacity": "30",
           "wm_font_size": "14", "wm_color": "#b00020", "wm_density": "1", "wm_angle": "30",
           "out_dpi": "100", "out_max_mb": "5"}

    # Preview
    r = client.post("/generate/preview", data=gen, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.headers["content-type"] == "image/jpeg"

    # Generate a bundle
    r = client.post("/generate", data=gen)
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    pdf = r.content
    m = re.search(r'_([A-Z0-9]{4})\.pdf"', r.headers["content-disposition"])
    issue_id = m.group(1)
    out = pymupdf.open(stream=pdf, filetype="pdf")
    assert out.page_count == 3 and all(p.get_text().strip() == "" for p in out)
    out.close()

    # One-off
    r = client.post("/oneoff", data={**gen, "doc": []},
                    files={"file": ("oneoff_Vb7Secret.jpg", make_jpeg(), "image/jpeg")})
    assert r.status_code == 200 and r.content.startswith(b"%PDF")

    # Log + verification
    page = client.get("/log").text
    assert f"#{issue_id}" in page and RECIPIENT in page
    entry = client.get(f"/log/{issue_id}").text
    assert hashlib.sha256(pdf).hexdigest() in entry
    r = client.post("/log/verify", data={"csrf": csrf}, files={"file": ("x.pdf", pdf, "application/pdf")},
                    follow_redirects=False)
    assert r.headers["location"] == f"/log/{issue_id}"

    # Settings round-trip
    r = client.post("/settings", data={"csrf": csrf, "wm_opacity": "40", "tpl_0_name": "Mine", "tpl_0_lang": "en",
                                       "tpl_0_text": "For {recipient} only – #{id}", "default_template": "0",
                                       "purposes": "Letting agent\nBank"}, follow_redirects=False)
    assert r.status_code == 303

    # Lock wipes access
    client.post("/lock", data={"csrf": csrf})
    assert client.get("/library", follow_redirects=False).status_code == 303

    # Nothing plaintext anywhere in the data dir.
    needles = [MARKER, RECIPIENT, PURPOSE, FILENAME, "oneoff_Vb7Secret", "Fred", "passport", "proof_of_address",
               "For {recipient}", "Letting agent", issue_id, "%PDF", "JFIF", "Exif", "SecretCam"]
    files = [p for p in cfg.data_dir.rglob("*") if p.is_file()]
    assert files
    for path in files:
        blob = path.read_bytes()
        if path.name == "users.json":
            # Only usernames, salts, KDF params and wrapped keys live here.
            assert b"fred" in blob
            continue
        assert blob.startswith((b"FLG1", b"FLS1")), f"{path} is not a filigrane ciphertext"
        for needle in needles:
            assert needle.encode() not in blob, f"{needle!r} found in {path}"
    assert not any(p.name.startswith(".tmp-") for p in files)
    # One-off input not stored: still exactly two blobs.
    assert len(list(cfg.data_dir.glob("vaults/*/blobs/*.enc"))) == 2


def test_quick_without_login(client, cfg):
    """Logged-out one-off: works with no session, stores nothing readable, and the
    entry only shows up in the user's log once they unlock."""
    page = client.get("/quick")
    assert page.status_code == 200 and 'name="log_to" value="fred"' in page.text
    form = {"recipient": RECIPIENT, "purpose": PURPOSE, "log_to": "fred", "template": "1"}
    up = {"file": ("quick_Qz8Secret.pdf", make_pdf(1), "application/pdf")}
    assert client.post("/quick/preview", data=form, files=up).headers["content-type"] == "image/jpeg"
    r = client.post("/quick", data=form, files=up)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    issue_id = re.search(r'_([A-Z0-9]{5})\.pdf"', r.headers["content-disposition"]).group(1)
    out = pymupdf.open(stream=r.content, filetype="pdf")
    assert out.page_count == 1 and out[0].get_text().strip() == ""
    out.close()

    # Sealed in the inbox, nothing plaintext, no blob stored.
    sealed = list(cfg.data_dir.glob("vaults/*/inbox/*.enc"))
    assert len(sealed) == 1
    blob = sealed[0].read_bytes()
    assert blob.startswith(b"FLS1")
    for needle in (RECIPIENT, PURPOSE, "quick_Qz8Secret", issue_id, MARKER):
        assert needle.encode() not in blob
    assert not list(cfg.data_dir.glob("vaults/*/blobs/*.enc"))

    # Bad inputs; cross-origin refused even without a session.
    assert client.post("/quick", data={**form, "log_to": "nobody"}, files=up).status_code == 400
    assert client.post("/quick", data=form, files=up, headers={"Origin": "https://evil.example"}).status_code == 403

    # Unlock moves it into the encrypted log.
    login(client)
    assert not list(cfg.data_dir.glob("vaults/*/inbox/*.enc"))
    entry = client.get(f"/log/{issue_id}").text
    assert RECIPIENT in entry and "Quick (no login)" in entry and "Pour " in entry
    assert hashlib.sha256(r.content).hexdigest() in entry


def test_quick_for_user_created_before_inboxes(cfg):
    """Users created before this feature get their key pair at their next unlock."""
    import json

    users = UserStore(cfg)
    users.create_user("old", PASSPHRASE)
    data = json.loads(users.path.read_text())
    del data["users"]["old"]["inbox"]
    users.path.write_text(json.dumps(data))
    with TestClient(create_app(cfg), base_url="http://testserver") as c:
        assert "Not available yet" in c.get("/quick").text
        c.post("/unlock", data={"username": "old", "passphrase": PASSPHRASE})
        assert 'value="old"' in c.get("/quick").text


def test_quick_can_be_disabled(cfg):
    cfg.quick = False
    UserStore(cfg).create_user("fred", PASSPHRASE)
    with TestClient(create_app(cfg), base_url="http://testserver") as c:
        assert c.get("/quick").status_code == 404
        assert "/quick" not in c.get("/unlock").text
