"""FastAPI application: server-rendered pages, no external assets."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import logging
import re
import secrets
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData, UploadFile

from . import render
from .config import Config
from .crypto import wipe
from .sessions import LoginLimiter, Session, SessionStore
from .store import DEFAULT_SETTINGS, DOC_TYPE_KEYS, DOC_TYPES, ID_RE, UserError, UserStore, Vault, now_iso

log = logging.getLogger("filigrane")
HERE = Path(__file__).parent
COOKIE = "filigrane_session"

ALLOWED_DPI = (100, 150, 200, 300)
ALLOWED_MAX_MB = (0, 1, 2, 5, 10, 20)
ISSUE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
PREVIEW_ID = "PREV"

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' blob: data:; style-src 'self'; script-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # Not "no-referrer": under that policy browsers send "Origin: null" on same-site form
    # POSTs, which the origin check below must refuse. "same-origin" keeps the real Origin
    # on our own requests and still sends nothing to other sites.
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class AuthRequired(Exception):
    pass


def same_origin(request: Request) -> bool:
    """State-changing requests must come from our own pages. Origin is authoritative when
    it's a real origin; "null" (privacy modes, some redirects) falls back to Referer, and a
    request with neither header (non-browser client) is left to the CSRF token check."""
    host = request.headers.get("host")
    origin = request.headers.get("origin")
    if origin is not None and origin != "null":
        return urlparse(origin).netloc == host
    referer = request.headers.get("referer")
    if referer:
        return urlparse(referer).netloc == host
    return origin is None


# -- small parsing helpers ------------------------------------------------------------


def clean_text(value: Any, limit: int) -> str:
    text = "" if value is None or isinstance(value, UploadFile) else str(value)
    text = "".join(ch for ch in text if ch.isprintable())
    return " ".join(text.split())[:limit]


def parse_date(value: Any) -> date | None:
    text = clean_text(value, 10)
    if not text:
        return None
    try:
        return date.fromisoformat(text)
    except ValueError as exc:
        raise UserError(f"Invalid date: {text}") from exc


def num(value: Any, default: float, lo: float, hi: float) -> float:
    try:
        x = float(str(value))
    except (TypeError, ValueError):
        return default
    if x != x:  # NaN
        return default
    return min(max(x, lo), hi)


def slug(text: str, limit: int = 40) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")
    return s[:limit].strip("-") or "x"


def valid_colour(value: Any, default: str) -> str:
    text = clean_text(value, 7)
    return text.lower() if re.fullmatch(r"#[0-9a-fA-F]{6}", text) else default


def new_issue_id(existing: set[str], length: int = 4) -> str:
    """4 characters for vault issuances. Quick (logged-out) ones use 5, since they can't
    see the log to avoid duplicates: the two kinds never collide with each other."""
    for _ in range(1000):
        candidate = "".join(secrets.choice(ISSUE_ALPHABET) for _ in range(length))
        if candidate not in existing and candidate != PREVIEW_ID:
            return candidate
    # 32^4 ≈ 1M IDs; only reachable if the log is enormous – widen instead of failing.
    return "".join(secrets.choice(ISSUE_ALPHABET) for _ in range(6))


def form_values(settings: dict, form: FormData | None = None) -> dict:
    """Values for the generation form: settings defaults, overridden by a submitted form."""
    wm, out = settings["watermark"], settings["output"]
    v: dict[str, Any] = {
        "recipient": "",
        "purpose": "",
        "valid_until": "",
        "template": settings["default_template"],
        "mode": "minimal",
        "wm_opacity": round(wm["opacity"] * 100),
        "wm_font_size": wm["font_size"],
        "wm_color": wm["color"],
        "wm_density": wm["density"],
        "wm_angle": wm["angle"],
        "out_dpi": out["dpi"],
        "out_greyscale": out["greyscale"],
        "out_max_mb": out["max_mb"],
        "docs": [],
    }
    if form is not None:
        for key in v:
            if key == "docs":
                v[key] = [d for d in form.getlist("doc") if isinstance(d, str)]
            elif key == "out_greyscale":
                v[key] = form.get(key) == "on"
            elif key in form:
                v[key] = clean_text(form.get(key), 120)
    return v


class GenParams:
    """Validated generation request."""

    def __init__(self, form: FormData, settings: dict, need_docs: bool):
        errors: list[str] = []
        self.recipient = clean_text(form.get("recipient"), 80)
        self.purpose = clean_text(form.get("purpose"), 80)
        if not self.recipient:
            errors.append("Recipient is required.")
        if not self.purpose:
            errors.append("Purpose is required.")
        try:
            self.valid_until = parse_date(form.get("valid_until"))
        except UserError as exc:
            errors.append(str(exc))
            self.valid_until = None

        templates = settings["templates"]
        idx = int(num(form.get("template"), settings["default_template"], 0, len(templates) - 1))
        self.template = templates[idx]

        wm, out = settings["watermark"], settings["output"]
        self.style = render.WatermarkStyle(
            opacity=num(form.get("wm_opacity"), wm["opacity"] * 100, 5, 90) / 100,
            font_size=num(form.get("wm_font_size"), wm["font_size"], 6, 48),
            color=valid_colour(form.get("wm_color"), wm["color"]),
            density=num(form.get("wm_density"), wm["density"], 0.3, 4),
            angle=num(form.get("wm_angle"), wm["angle"], -90, 90),
        )
        dpi = int(num(form.get("out_dpi"), out["dpi"], 72, 300))
        self.dpi = dpi if dpi in ALLOWED_DPI else 150
        self.greyscale = form.get("out_greyscale") == "on"
        max_mb = int(num(form.get("out_max_mb"), out["max_mb"], 0, 20))
        self.max_mb = max_mb if max_mb in ALLOWED_MAX_MB else 0
        self.mode = "full" if form.get("mode") == "full" else "minimal"

        seen: set[str] = set()
        self.doc_ids: list[str] = []
        for d in form.getlist("doc"):
            if isinstance(d, str) and ID_RE.match(d) and d not in seen:
                seen.add(d)
                self.doc_ids.append(d)
        if need_docs and not self.doc_ids:
            errors.append("Pick at least one document.")
        self.errors = errors

    def text(self, issue_id: str, issued: date) -> str:
        return render.watermark_text(
            self.template["text"], recipient=self.recipient, purpose=self.purpose, issued=issued,
            valid_until=self.valid_until, issue_id=issue_id, lang=self.template.get("lang", "en"),
        )

    def settings_record(self) -> dict:
        s = self.style
        return {
            "template": self.template["name"], "lang": self.template.get("lang", "en"), "mode": self.mode,
            "opacity": s.opacity, "font_size": s.font_size, "color": s.color, "density": s.density,
            "angle": s.angle, "dpi": self.dpi, "greyscale": self.greyscale, "max_mb": self.max_mb,
        }


# -- application ----------------------------------------------------------------------


def create_app(cfg: Config | None = None) -> FastAPI:
    cfg = cfg or Config.from_env()
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    users = UserStore(cfg)
    sessions = SessionStore(cfg.idle_timeout, cfg.max_session_age)
    limiter = LoginLimiter()
    _keep_uploads_in_memory(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        unlock_slots = asyncio.Semaphore(cfg.max_concurrent_unlocks)
        _app.state.unlock_slots = unlock_slots

        async def sweeper() -> None:
            while True:
                await asyncio.sleep(15)
                sessions.sweep()

        task = asyncio.create_task(sweeper())
        try:
            yield
        finally:
            task.cancel()
            sessions.destroy_all()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.cfg, app.state.users, app.state.sessions, app.state.limiter = cfg, users, sessions, limiter
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    type_labels = dict(DOC_TYPES)
    templates.env.globals.update(DOC_TYPES=DOC_TYPES, ALLOWED_DPI=ALLOWED_DPI, ALLOWED_MAX_MB=ALLOWED_MAX_MB)
    templates.env.filters["doctype"] = lambda k: type_labels.get(k, k)
    templates.env.filters["when"] = lambda iso: (iso or "")[:16].replace("T", " ")

    # -- middleware / errors --------------------------------------------------------
    @app.middleware("http")
    async def security(request: Request, call_next):
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if not same_origin(request):
                return PlainTextResponse("Cross-origin request refused.", status_code=403)
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(AuthRequired)
    async def _auth_required(request: Request, _exc: AuthRequired):
        if request.headers.get("x-requested-with") == "fetch":
            return JSONResponse({"error": "locked"}, status_code=401)
        resp = RedirectResponse("/unlock?expired=1" if request.cookies.get(COOKIE) else "/unlock", status_code=303)
        resp.delete_cookie(COOKIE, path="/")
        return resp

    # -- dependencies ---------------------------------------------------------------
    def current_session(request: Request) -> Session:
        s = sessions.get(request.cookies.get(COOKIE))
        if s is None:
            raise AuthRequired()
        return s

    async def checked_session(request: Request) -> Session:
        """Session + CSRF token check, for every state-changing request."""
        s = current_session(request)
        token = request.headers.get("x-csrf-token")
        if token is None and request.headers.get("content-type", "").startswith(
            ("multipart/form-data", "application/x-www-form-urlencoded")
        ):
            token = (await request.form()).get("csrf")
        if not isinstance(token, str) or not hmac.compare_digest(token, s.csrf):
            raise HTTPException(status_code=403, detail="Invalid form token – reload the page and try again.")
        return s

    def vault_for(s: Session) -> Vault:
        return Vault(cfg, s.uid, s.key)

    def drain_inbox(s: Session) -> int:
        """Move quick-watermark entries sealed to this user into their encrypted log."""
        sk = users.inbox_secret(s.username, s.key)
        try:
            return vault_for(s).drain_inbox(s.uid, sk)
        finally:
            wipe(sk)

    def page(request: Request, name: str, s: Session | None = None, status: int = 200, **ctx: Any):
        context = {
            "session": s,
            "csrf": s.csrf if s else "",
            "idle_timeout": cfg.idle_timeout,
            "flashes": s.pop_flashes() if s else [],
            "path": request.url.path,
            "quick": cfg.quick,
            **ctx,
        }
        return templates.TemplateResponse(request, name, context, status_code=status)

    def redirect(url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303)

    def get_doc(v: Vault, doc_id: str) -> dict:
        if not ID_RE.match(doc_id):
            raise HTTPException(404)
        try:
            return v.get_document(doc_id)
        except KeyError:
            raise HTTPException(404) from None

    async def read_upload(form: FormData, field: str = "file") -> tuple[bytes, str]:
        up = form.get(field)
        if not isinstance(up, UploadFile) or not up.filename:
            raise UserError("Choose a file first.")
        try:
            data = await up.read(cfg.max_upload_bytes + 1)
        finally:
            await up.close()
        if not data:
            raise UserError("The file is empty.")
        if len(data) > cfg.max_upload_bytes:
            raise UserError(f"File too large (limit {cfg.max_upload_mb} MB).")
        return data, clean_text(Path(up.filename).name, 120)

    def pdf_response(pdf: bytes, filename: str) -> Response:
        return Response(
            pdf,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"},
        )

    # -- auth -----------------------------------------------------------------------
    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    @app.get("/")
    def root(request: Request):
        return redirect("/library" if sessions.get(request.cookies.get(COOKIE)) else "/unlock")

    @app.get("/unlock")
    def unlock_form(request: Request, expired: int = 0):
        return page(request, "unlock.html", expired=bool(expired), has_users=bool(users.list_users()))

    @app.post("/unlock")
    async def unlock(request: Request):
        form = await request.form()
        username = clean_text(form.get("username"), 64).lower()
        passphrase = str(form.get("passphrase") or "")[:1024]
        ip = request.client.host if request.client else "unknown"
        ctx = {"username": username, "has_users": True, "expired": False}
        wait = limiter.retry_after(username, ip)
        if wait:
            return page(request, "unlock.html", status=429, error=f"Too many failed attempts. Try again in {wait} s.", **ctx)
        async with request.app.state.unlock_slots:
            result = await run_in_threadpool(users.unlock, username, passphrase)
        if result is None:
            limiter.record_failure(username, ip)
            log.warning("failed unlock for %r from %s", username, ip)
            return page(request, "unlock.html", status=401, error="Wrong username or passphrase.", **ctx)
        limiter.record_success(username, ip)
        if old := request.cookies.get(COOKIE):
            sessions.destroy(old)
        uid, key = result
        s = sessions.create(username, uid, key)
        if moved := await run_in_threadpool(drain_inbox, s):
            s.flash(f"{moved} quick watermark{'s' if moved > 1 else ''} added to your log.")
        resp = redirect("/library")
        resp.set_cookie(COOKIE, s.token, httponly=True, secure=cfg.cookie_secure, samesite="strict", path="/")
        return resp

    @app.post("/lock")
    def lock(s: Session = Depends(checked_session)):
        sessions.destroy(s.token)
        resp = redirect("/unlock")
        resp.delete_cookie(COOKIE, path="/")
        return resp

    # -- library --------------------------------------------------------------------
    @app.get("/library")
    def library(request: Request, s: Session = Depends(current_session)):
        docs = sorted(
            vault_for(s).documents(),
            key=lambda d: (d.get("owner", "").lower(), d.get("type", ""), d.get("label", "").lower()),
        )
        return page(request, "library.html", s, docs=docs, today=date.today().isoformat())

    def doc_meta(form: FormData) -> dict:
        doc_type = clean_text(form.get("type"), 32)
        if doc_type not in DOC_TYPE_KEYS:
            raise UserError("Pick a document type.")
        issue, expiry = parse_date(form.get("issue_date")), parse_date(form.get("expiry_date"))
        return {
            "type": doc_type,
            "label": clean_text(form.get("label"), 80),
            "owner": clean_text(form.get("owner"), 60),
            "issue_date": issue.isoformat() if issue else "",
            "expiry_date": expiry.isoformat() if expiry else "",
        }

    @app.post("/documents")
    async def upload(request: Request, s: Session = Depends(checked_session)):
        form = await request.form()
        try:
            meta = doc_meta(form)
            data, filename = await read_upload(form)
            kind, pages = await run_in_threadpool(render.count_pages, data, cfg.max_pages)
        except (UserError, render.UnsupportedDocument) as exc:
            s.flash(str(exc), "error")
            return redirect("/library")
        meta.update(filename=filename, kind=kind, size=len(data), pages=pages)
        meta["label"] = meta["label"] or Path(filename).stem[:80]
        doc = await run_in_threadpool(vault_for(s).add_document, data, meta)
        s.flash(f"Stored “{doc['label']}” (encrypted).")
        return redirect(f"/documents/{doc['id']}")

    @app.get("/documents/{doc_id}")
    def document(request: Request, doc_id: str, s: Session = Depends(current_session)):
        doc = get_doc(vault_for(s), doc_id)
        return page(request, "document.html", s, doc=doc)

    @app.post("/documents/{doc_id}")
    async def document_update(request: Request, doc_id: str, s: Session = Depends(checked_session)):
        v = vault_for(s)
        get_doc(v, doc_id)
        try:
            v.update_document(doc_id, doc_meta(await request.form()))
            s.flash("Saved.")
        except UserError as exc:
            s.flash(str(exc), "error")
        return redirect(f"/documents/{doc_id}")

    @app.post("/documents/{doc_id}/delete")
    def document_delete(doc_id: str, s: Session = Depends(checked_session)):
        v = vault_for(s)
        doc = get_doc(v, doc_id)
        v.delete_document(doc_id)
        s.flash(f"Deleted “{doc['label']}”.")
        return redirect("/library")

    @app.get("/documents/{doc_id}/original")
    def document_original(doc_id: str, s: Session = Depends(current_session)):
        v = vault_for(s)
        doc = get_doc(v, doc_id)
        filename = slug(Path(doc.get("filename", "original")).stem) + "." + {"jpeg": "jpg"}.get(doc["kind"], doc["kind"])
        return Response(
            v.read_blob(doc_id),
            media_type=render.KIND_MIME.get(doc["kind"], "application/octet-stream"),
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/documents/{doc_id}/pages/{n}")
    async def document_page(doc_id: str, n: int, s: Session = Depends(current_session)):
        v = vault_for(s)
        get_doc(v, doc_id)
        try:
            jpeg = await run_in_threadpool(render.render_page_preview, v.read_blob(doc_id), n)
        except IndexError:
            raise HTTPException(404) from None
        return Response(jpeg, media_type="image/jpeg")

    @app.get("/documents/{doc_id}/masks")
    def masks_editor(request: Request, doc_id: str, page_no: int = 0, s: Session = Depends(current_session)):
        doc = get_doc(vault_for(s), doc_id)
        page_no = min(max(page_no, 0), doc["pages"] - 1)
        rects = doc.get("masks", {}).get(str(page_no), [])
        return page(request, "masks.html", s, doc=doc, page_no=page_no, rects=rects)

    @app.post("/documents/{doc_id}/masks")
    async def masks_save(request: Request, doc_id: str, s: Session = Depends(checked_session)):
        v = vault_for(s)
        doc = get_doc(v, doc_id)
        try:
            body = await request.json()
            page_no = int(body["page"])
            rects = [[min(max(float(x), 0.0), 1.0) for x in r] for r in body["rects"]]
        except (ValueError, KeyError, TypeError):
            raise HTTPException(400, "Bad mask data") from None
        if not 0 <= page_no < doc["pages"] or len(rects) > 100 or any(len(r) != 4 for r in rects):
            raise HTTPException(400, "Bad mask data")
        rects = [r for r in rects if abs(r[2] - r[0]) > 0.002 and abs(r[3] - r[1]) > 0.002]
        masks = dict(doc.get("masks", {}))
        if rects:
            masks[str(page_no)] = rects
        else:
            masks.pop(str(page_no), None)
        v.update_document(doc_id, {"masks": masks})
        return {"ok": True, "count": len(rects)}

    # -- generation -----------------------------------------------------------------
    def sources_for(v: Vault, params: GenParams) -> list[render.Source]:
        out = []
        for doc_id in params.doc_ids:
            doc = get_doc(v, doc_id)
            masks = doc.get("masks", {}) if params.mode == "minimal" else {}
            out.append(render.Source(v.read_blob(doc_id), masks))
        return out

    def issue(v: Vault, params: GenParams, sources: list[render.Source], documents: list[dict]):
        issue_id = new_issue_id({e["id"] for e in v.log_entries()})
        result, entry, filename = render_issue(params, sources, documents, issue_id)
        v.append_log(entry)
        return result, issue_id, filename

    def render_issue(params: GenParams, sources: list[render.Source], documents: list[dict], issue_id: str):
        today = date.today()
        text = params.text(issue_id, today)
        opts = render.OutputOptions(
            dpi=params.dpi, greyscale=params.greyscale,
            max_bytes=params.max_mb * 1024 * 1024 if params.max_mb else None,
        )
        result = render.render_output(sources, text, params.style, opts, issue_id, cfg.max_pages, cfg.font_path)
        digest = hashlib.sha256(result.pdf).hexdigest()
        entry = {
            "id": issue_id,
            "ts": now_iso(),
            "recipient": params.recipient,
            "recipient_key": params.recipient.casefold(),  # groups entries for the v2 per-recipient view
            "purpose": params.purpose,
            "issued": today.isoformat(),
            "valid_until": params.valid_until.isoformat() if params.valid_until else "",
            "text": text,
            "documents": documents,
            "settings": params.settings_record(),
            "pages": result.pages,
            "bytes": len(result.pdf),
            "jpeg_quality": result.quality,
            "effective_dpi": result.effective_dpi,
            "target_met": result.target_met,
            "sha256": digest,
        }
        filename = f"{slug(params.recipient)}_{slug(params.purpose)}_{issue_id}.pdf"
        return result, entry, filename

    def preview_text(params: GenParams) -> str:
        return params.text(PREVIEW_ID, date.today())

    @app.get("/generate")
    def generate_form(request: Request, s: Session = Depends(current_session)):
        v = vault_for(s)
        settings = v.settings()
        values = form_values(settings)
        values["docs"] = [d for d in request.query_params.getlist("doc") if ID_RE.match(d)]
        return page(request, "generate.html", s, docs=v.documents(), settings=settings, values=values)

    @app.post("/generate/preview")
    async def generate_preview(request: Request, s: Session = Depends(checked_session)):
        v = vault_for(s)
        params = GenParams(await request.form(), v.settings(), need_docs=True)
        if params.errors:
            return PlainTextResponse(" ".join(params.errors), status_code=422)
        params.doc_ids = params.doc_ids[:1]  # preview shows page 1 of the first document only
        source = sources_for(v, params)[0]
        try:
            jpeg = await run_in_threadpool(
                render.render_preview, source, preview_text(params), params.style, params.greyscale,
                cfg.max_pages, cfg.font_path,
            )
        except render.UnsupportedDocument as exc:
            return PlainTextResponse(str(exc), status_code=422)
        return Response(jpeg, media_type="image/jpeg")

    @app.post("/generate")
    async def generate(request: Request, s: Session = Depends(checked_session)):
        v = vault_for(s)
        settings = v.settings()
        form = await request.form()
        params = GenParams(form, settings, need_docs=True)
        docs = v.documents()

        def fail(msg: str):
            return page(request, "generate.html", s, status=400, docs=docs, settings=settings,
                        values=form_values(settings, form), error=msg)

        if params.errors:
            return fail(" ".join(params.errors))
        sources = sources_for(v, params)
        documents = []
        for doc_id in params.doc_ids:
            d = get_doc(v, doc_id)
            documents.append({k: d.get(k, "") for k in ("id", "label", "type", "owner", "issue_date", "expiry_date")}
                             | {"masked": params.mode == "minimal" and bool(d.get("masks"))})
        try:
            result, issue_id, filename = await run_in_threadpool(issue, v, params, sources, documents)
        except render.UnsupportedDocument as exc:
            return fail(str(exc))
        log.info("issued #%s (%d pages, %d bytes)", issue_id, result.pages, len(result.pdf))
        return pdf_response(result.pdf, filename)

    # -- one-off --------------------------------------------------------------------
    @app.get("/oneoff")
    def oneoff_form(request: Request, s: Session = Depends(current_session)):
        settings = vault_for(s).settings()
        return page(request, "oneoff.html", s, settings=settings, values=form_values(settings))

    @app.post("/oneoff/preview")
    async def oneoff_preview(request: Request, s: Session = Depends(checked_session)):
        form = await request.form()
        params = GenParams(form, vault_for(s).settings(), need_docs=False)
        if params.errors:
            return PlainTextResponse(" ".join(params.errors), status_code=422)
        try:
            data, _ = await read_upload(form)
            jpeg = await run_in_threadpool(
                render.render_preview, render.Source(data), preview_text(params), params.style,
                params.greyscale, cfg.max_pages, cfg.font_path,
            )
        except (UserError, render.UnsupportedDocument) as exc:
            return PlainTextResponse(str(exc), status_code=422)
        return Response(jpeg, media_type="image/jpeg")

    @app.post("/oneoff")
    async def oneoff(request: Request, s: Session = Depends(checked_session)):
        v = vault_for(s)
        settings = v.settings()
        form = await request.form()
        params = GenParams(form, settings, need_docs=False)

        def fail(msg: str):
            return page(request, "oneoff.html", s, status=400, settings=settings,
                        values=form_values(settings, form), error=msg)

        if params.errors:
            return fail(" ".join(params.errors))
        try:
            data, filename = await read_upload(form)
            documents = [{"one_off": True, "filename": filename, "sha256_in": hashlib.sha256(data).hexdigest()}]
            result, issue_id, out_name = await run_in_threadpool(issue, v, params, [render.Source(data)], documents)
        except (UserError, render.UnsupportedDocument) as exc:
            return fail(str(exc))
        del data  # never stored
        log.info("issued one-off #%s", issue_id)
        return pdf_response(result.pdf, out_name)

    # -- quick: one-off without logging in ---------------------------------------------
    # Needs no vault key: the file is only held in memory, the built-in settings are used,
    # and the log entry is sealed to the chosen user's public key (readable after unlock).
    # No session means no CSRF token; the Origin check in the middleware covers these POSTs.
    def quick_settings() -> dict:
        return copy.deepcopy(DEFAULT_SETTINGS)

    def quick_page(request: Request, status: int = 200, form: FormData | None = None, **ctx: Any):
        settings = quick_settings()
        recipients = list(users.inbox_recipients())
        log_to = clean_text(form.get("log_to"), 64) if form is not None else ""
        return page(request, "quick.html", status=status, settings=settings,
                    values=form_values(settings, form), recipients=recipients,
                    log_to=log_to or (recipients[0] if recipients else ""), **ctx)

    def quick_enabled() -> None:
        if not cfg.quick:
            raise HTTPException(404)

    @app.get("/quick", dependencies=[Depends(quick_enabled)])
    def quick_form(request: Request):
        return quick_page(request)

    @app.post("/quick/preview", dependencies=[Depends(quick_enabled)])
    async def quick_preview(request: Request):
        form = await request.form()
        params = GenParams(form, quick_settings(), need_docs=False)
        if params.errors:
            return PlainTextResponse(" ".join(params.errors), status_code=422)
        try:
            data, _ = await read_upload(form)
            jpeg = await run_in_threadpool(
                render.render_preview, render.Source(data), preview_text(params), params.style,
                params.greyscale, cfg.max_pages, cfg.font_path,
            )
        except (UserError, render.UnsupportedDocument) as exc:
            return PlainTextResponse(str(exc), status_code=422)
        return Response(jpeg, media_type="image/jpeg")

    @app.post("/quick", dependencies=[Depends(quick_enabled)])
    async def quick(request: Request):
        form = await request.form()
        params = GenParams(form, quick_settings(), need_docs=False)
        recipients = users.inbox_recipients()
        target = recipients.get(clean_text(form.get("log_to"), 64).lower())
        if target is None:
            return quick_page(request, 400, form, error="Choose whose log this goes into.")
        if params.errors:
            return quick_page(request, 400, form, error=" ".join(params.errors))
        try:
            data, filename = await read_upload(form)
            documents = [{"one_off": True, "quick": True, "filename": filename,
                          "sha256_in": hashlib.sha256(data).hexdigest()}]
            issue_id = new_issue_id(set(), length=5)
            result, entry, out_name = await run_in_threadpool(
                render_issue, params, [render.Source(data)], documents, issue_id)
        except (UserError, render.UnsupportedDocument) as exc:
            return quick_page(request, 400, form, error=str(exc))
        del data  # never stored
        entry["via"] = "quick"
        uid, public_key = target
        await run_in_threadpool(Vault.deliver, cfg, uid, public_key, entry)
        log.info("issued quick #%s", issue_id)
        return pdf_response(result.pdf, out_name)

    # -- log ------------------------------------------------------------------------
    @app.get("/log")
    def log_list(request: Request, s: Session = Depends(current_session)):
        drain_inbox(s)
        entries = list(reversed(vault_for(s).log_entries()))
        return page(request, "log.html", s, entries=entries)

    @app.get("/log/{issue_id}")
    def log_entry(request: Request, issue_id: str, s: Session = Depends(current_session)):
        drain_inbox(s)
        for e in vault_for(s).log_entries():
            if e["id"] == issue_id.upper().lstrip("#"):
                return page(request, "log_entry.html", s, e=e)
        raise HTTPException(404)

    @app.post("/log/verify")
    async def log_verify(request: Request, s: Session = Depends(checked_session)):
        try:
            data, _ = await read_upload(await request.form())
        except UserError as exc:
            s.flash(str(exc), "error")
            return redirect("/log")
        digest = hashlib.sha256(data).hexdigest()
        drain_inbox(s)
        for e in vault_for(s).log_entries():
            if hmac.compare_digest(e["sha256"], digest):
                s.flash(f"Match: this file is issuance #{e['id']} for {e['recipient']}, unmodified.")
                return redirect(f"/log/{e['id']}")
        s.flash("No match: this exact file was not issued by filigrane (or it has been modified). "
                "Look for the #ID in the watermark.", "error")
        return redirect("/log")

    # -- settings -------------------------------------------------------------------
    @app.get("/settings")
    def settings_form(request: Request, s: Session = Depends(current_session)):
        return page(request, "settings.html", s, settings=vault_for(s).settings())

    @app.post("/settings")
    async def settings_save(request: Request, s: Session = Depends(checked_session)):
        v = vault_for(s)
        cur = v.settings()
        form = await request.form()
        wm, out = cur["watermark"], cur["output"]
        new_templates = []
        for i in range(len(cur["templates"]) + 1):
            if form.get(f"tpl_{i}_delete") == "on":
                continue
            name = clean_text(form.get(f"tpl_{i}_name"), 40)
            text = clean_text(form.get(f"tpl_{i}_text"), 200)
            lang = "fr" if form.get(f"tpl_{i}_lang") == "fr" else "en"
            if name and text:
                new_templates.append({"name": name, "lang": lang, "text": text})
        if not new_templates:
            s.flash("Keep at least one template.", "error")
            return redirect("/settings")
        default_tpl = int(num(form.get("default_template"), 0, 0, len(new_templates) - 1))
        purposes = [p for p in (clean_text(line, 80) for line in str(form.get("purposes", "")).splitlines()) if p][:30]
        dpi = int(num(form.get("out_dpi"), out["dpi"], 72, 300))
        max_mb = int(num(form.get("out_max_mb"), out["max_mb"], 0, 20))
        v.save_settings({
            "watermark": {
                "opacity": num(form.get("wm_opacity"), wm["opacity"] * 100, 5, 90) / 100,
                "font_size": num(form.get("wm_font_size"), wm["font_size"], 6, 48),
                "color": valid_colour(form.get("wm_color"), wm["color"]),
                "density": num(form.get("wm_density"), wm["density"], 0.3, 4),
                "angle": num(form.get("wm_angle"), wm["angle"], -90, 90),
            },
            "output": {
                "dpi": dpi if dpi in ALLOWED_DPI else 150,
                "greyscale": form.get("out_greyscale") == "on",
                "max_mb": max_mb if max_mb in ALLOWED_MAX_MB else 0,
            },
            "templates": new_templates,
            "default_template": default_tpl,
            "purposes": purposes,
        })
        s.flash("Settings saved.")
        return redirect("/settings")

    @app.post("/settings/passphrase")
    async def passphrase_change(request: Request, s: Session = Depends(checked_session)):
        form = await request.form()
        current, new, confirm = (str(form.get(k) or "")[:1024] for k in ("current", "new", "confirm"))
        ip = request.client.host if request.client else "unknown"
        if wait := limiter.retry_after(s.username, ip):
            s.flash(f"Too many failed attempts. Try again in {wait} s.", "error")
            return redirect("/settings")
        if new != confirm:
            s.flash("The new passphrases do not match.", "error")
            return redirect("/settings")
        async with request.app.state.unlock_slots:
            ok = await run_in_threadpool(users.unlock, s.username, current)
        if ok is None:
            limiter.record_failure(s.username, ip)
            s.flash("Current passphrase is wrong.", "error")
            return redirect("/settings")
        wipe(ok[1])
        try:
            async with request.app.state.unlock_slots:
                await run_in_threadpool(users.change_passphrase, s.username, s.key, new)
        except UserError as exc:
            s.flash(str(exc), "error")
            return redirect("/settings")
        s.flash("Passphrase changed. Your documents did not need re-encrypting; your recovery code still works.")
        return redirect("/settings")

    return app


def _keep_uploads_in_memory(cfg: Config) -> None:
    """Starlette spools uploads over 1 MB to a temp file. Raise the threshold above the
    upload limit so plaintext never leaves RAM (/tmp is also a tmpfs in the container)."""
    try:
        from starlette.formparsers import MultiPartParser
    except ImportError:  # pragma: no cover
        return
    if hasattr(MultiPartParser, "spool_max_size"):
        MultiPartParser.spool_max_size = cfg.max_upload_bytes + 1024 * 1024
    else:  # pragma: no cover
        log.warning("Starlette has no spool_max_size; large uploads may be spooled to /tmp (tmpfs).")
