from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from sluice import __version__
from sluice.audit.report import load_session_report, sqlite_sink
from sluice.audit.sink import AuditFilter
from sluice.config.schema import SluiceConfig
from sluice.dashboard import auth as auth_mod
from sluice.dashboard import db as dbh
from sluice.dashboard import tokens as tokens_mod
from sluice.dashboard.mail import Mailer, MailerConfig
from sluice.dashboard.workmap import build_workmap
from sluice.session import taint
from sluice.session.compact import compact_text

if TYPE_CHECKING:
    from sluice.audit.sink import AuditSink

_DASHBOARD_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=str(_DASHBOARD_DIR / "templates"))

_TAB_TAGS = {
    "Operations journal": "journal",
    "Traffic": "traffic",
    "Events": "events",
    "Sessions": "sessions",
    "API tokens": "tokens",
    "Connect a client": "connect",
    "Features": "features",
    "Workmap": "workmap",
    "Sign in": "sign in",
    "Enter code": "verify",
}


class SignInRequired(Exception):
    pass


_OTP_DEV_COOKIE = "sluice_otp_dev"
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})


def _auth_settings(cfg: SluiceConfig) -> auth_mod.AuthSettings:
    a = cfg.dashboard.auth
    return auth_mod.AuthSettings(
        allowed_emails=tuple(a.allowed_emails),
        session_lifetime_days=a.session_lifetime_days,
        otp_lifetime_minutes=a.otp_lifetime_minutes,
        cookie_secure=a.cookie_secure,
    )


def _mailer(cfg: SluiceConfig) -> Mailer:
    m = cfg.dashboard.smtp
    base = MailerConfig(
        host=m.host,
        port=m.port,
        username=m.username,
        password=m.password,
        starttls=m.starttls,
        from_addr=m.from_addr,
        from_name=m.from_name,
        inbox_dir=m.inbox_dir or None,
        print_fallback=m.print_fallback,
    )
    return Mailer(MailerConfig.from_env(base))


def create_dashboard(cfg: SluiceConfig, audit: AuditSink | None) -> FastAPI:
    app = FastAPI(title="Sluice Dashboard", docs_url=None, redoc_url=None)
    sqlite = sqlite_sink(audit)
    static_dir = _DASHBOARD_DIR / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    settings = _auth_settings(cfg)
    mailer = _mailer(cfg)
    state_conn: sqlite3.Connection = dbh.connect(cfg.dashboard.auth.state_db)
    app.state.state_conn = state_conn
    app.state.mailer = mailer

    # ---------- helpers ----------

    def current_email(request: Request) -> str | None:
        if not cfg.dashboard.auth.enabled:
            return "local"
        tok = request.cookies.get(auth_mod.SESSION_COOKIE)
        return auth_mod.resolve_session(state_conn, tok)

    def bearer_owner(request: Request) -> str | None:
        auth_h = request.headers.get("Authorization", "")
        raw = auth_h[7:].strip() if auth_h.lower().startswith("bearer ") else ""
        if not raw:
            return None
        row = tokens_mod.verify_raw(state_conn, raw)
        if row is None:
            return None
        return str(row["owner_email"])

    def show_code_in_browser(request: Request) -> bool:
        """Local serve with no SMTP: this browser is the inbox."""
        if mailer.is_real():
            return False
        if (cfg.proxy.host or "").lower() not in _LOOPBACK:
            return False
        client = (request.client.host if request.client else "") or ""
        return client in _LOOPBACK

    def require_email(request: Request) -> str:
        email = current_email(request)
        if email is None:
            raise SignInRequired()
        return email

    def require_email_or_token(request: Request) -> str:
        email = current_email(request)
        if email is not None:
            return email
        owner = bearer_owner(request)
        if owner is not None:
            return owner
        raise HTTPException(
            status_code=401,
            detail="Sign in or send Authorization: Bearer <slk_ token>",
        )

    def tmpl(request: Request, name: str, ctx: dict) -> HTMLResponse:
        title = ctx.get("title", "journal")
        base = {
            "title": title,
            "tag": ctx.get("tag") or _TAB_TAGS.get(title, str(title).lower()),
            "version": __version__,
            "auth_enabled": cfg.dashboard.auth.enabled,
            "signed_in_as": current_email(request),
            "mailer_real": mailer.is_real(),
            "mount": cfg.dashboard.path.rstrip("/"),
        }
        base.update(ctx)
        base["tag"] = ctx.get("tag") or _TAB_TAGS.get(base["title"], str(base["title"]).lower())
        return templates.TemplateResponse(request, name, base)

    @app.exception_handler(SignInRequired)
    async def _need_signin(_request: Request, _exc: SignInRequired):
        return RedirectResponse(
            url=f"{cfg.dashboard.path.rstrip('/')}/signin",
            status_code=302,
        )

    # ---------- auth routes ----------

    @app.get("/signin", response_class=HTMLResponse)
    async def signin_get(request: Request):
        if current_email(request):
            return RedirectResponse(url=f"{cfg.dashboard.path.rstrip('/')}/", status_code=302)
        return tmpl(request, "signin.html", {"title": "Sign in", "error": None, "email": ""})

    @app.post("/signin", response_class=HTMLResponse)
    async def signin_post(request: Request, email: str = Form(...)):
        email = auth_mod.normalize_email(email)
        if not auth_mod.is_valid_email(email):
            return tmpl(request, "signin.html", {"title": "Sign in", "error": "That does not look like an email.", "email": email})
        if not auth_mod.is_allowed(email, settings):
            return tmpl(request, "signin.html", {"title": "Sign in", "error": "This address is not allowed to sign in.", "email": email})
        try:
            code = auth_mod.issue_code(state_conn, email, settings)
        except auth_mod.RateLimited as e:
            return tmpl(request, "signin.html", {"title": "Sign in", "error": str(e), "email": email})

        mailer.send_signin_code(to=email, code=code, ttl_minutes=settings.otp_lifetime_minutes)

        resp = RedirectResponse(url=f"{cfg.dashboard.path.rstrip('/')}/verify?email={email}", status_code=303)
        if show_code_in_browser(request):
            resp.set_cookie(
                _OTP_DEV_COOKIE,
                code,
                max_age=settings.otp_lifetime_minutes * 60,
                httponly=True,
                samesite="lax",
                secure=settings.cookie_secure,
                path="/",
            )
        return resp

    @app.get("/verify", response_class=HTMLResponse)
    async def verify_get(request: Request, email: str = ""):
        local_code = None
        if show_code_in_browser(request):
            raw = request.cookies.get(_OTP_DEV_COOKIE, "")
            if raw.isdigit() and len(raw) == 6:
                local_code = raw
        return tmpl(
            request,
            "verify.html",
            {"title": "Enter code", "error": None, "email": email, "local_code": local_code},
        )

    @app.post("/verify", response_class=HTMLResponse)
    async def verify_post(request: Request, email: str = Form(...), code: str = Form(...)):
        email = auth_mod.normalize_email(email)
        code = code.strip().replace(" ", "").replace("-", "")
        local_code = request.cookies.get(_OTP_DEV_COOKIE) if show_code_in_browser(request) else None
        if not auth_mod.is_valid_email(email) or not code.isdigit() or len(code) != 6:
            return tmpl(
                request,
                "verify.html",
                {
                    "title": "Enter code",
                    "error": "That code is not a 6-digit number.",
                    "email": email,
                    "local_code": local_code,
                },
            )
        try:
            auth_mod.verify_code(state_conn, email, code)
        except auth_mod.InvalidCode as e:
            return tmpl(
                request,
                "verify.html",
                {
                    "title": "Enter code",
                    "error": str(e),
                    "email": email,
                    "local_code": local_code,
                },
            )

        token = auth_mod.open_session(
            state_conn, email, settings, user_agent=request.headers.get("user-agent", "")[:200]
        )
        resp = RedirectResponse(url=f"{cfg.dashboard.path.rstrip('/')}/", status_code=303)
        resp.set_cookie(
            auth_mod.SESSION_COOKIE,
            token,
            max_age=settings.session_lifetime_days * 86400,
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            path="/",
        )
        resp.delete_cookie(_OTP_DEV_COOKIE, path="/")
        return resp

    @app.post("/signout")
    async def signout(request: Request):
        tok = request.cookies.get(auth_mod.SESSION_COOKIE)
        auth_mod.close_session(state_conn, tok)
        # When auth is off, nothing to sign out from — send the browser to the
        # root so the user doesn't end up on a signin page that then bounces
        # them straight back.
        target = (
            f"{cfg.dashboard.path.rstrip('/')}/signin"
            if cfg.dashboard.auth.enabled
            else f"{cfg.dashboard.path.rstrip('/')}/"
        )
        resp = RedirectResponse(url=target, status_code=303)
        # Overwrite the cookies with empty values and max_age=0, matching the
        # original attributes so browsers reliably drop them. starlette's
        # delete_cookie() omits samesite/secure which some browsers treat as a
        # different cookie and keep the original.
        for name in (auth_mod.SESSION_COOKIE, _OTP_DEV_COOKIE):
            resp.set_cookie(
                name,
                value="",
                max_age=0,
                expires=0,
                path="/",
                httponly=True,
                samesite="lax",
                secure=settings.cookie_secure,
            )
        return resp

    # ---------- journal (home) ----------

    @app.get("/", response_class=HTMLResponse)
    async def home(request: Request):
        if cfg.dashboard.auth.enabled and current_email(request) is None:
            return tmpl(request, "intro.html", {"title": "Sluice", "error": None})

        stats = (
            await sqlite.stats_last_24h()
            if sqlite
            else {"actions": {}, "detectors": {}, "total": 0, "tool_calls": 0, "rpc_errors": 0}
        )
        active_sessions = taint.store().session_count() if taint.store() else 0
        blocked = int(stats.get("actions", {}).get("block", 0))
        total = int(stats.get("total", 0))
        return tmpl(
            request,
            "overview.html",
            {
                "title": "Operations journal",
                "stats": stats,
                "active_sessions": active_sessions,
                "blocked_today": blocked,
                "events_total": total,
                "signed_in_as": current_email(request),
            },
        )

    @app.get("/traffic", response_class=HTMLResponse)
    async def traffic(request: Request):
        require_email(request)
        report = None
        if sqlite:
            ids = await sqlite.recent_session_ids(1)
            if ids:
                report = await load_session_report(sqlite, ids[0])
        return tmpl(request, "traffic.html", {"title": "Traffic", "report": report})

    @app.get("/events", response_class=HTMLResponse)
    async def events(
        request: Request,
        upstream: str | None = None,
        action: str | None = None,
        session_id: str | None = None,
    ):
        require_email(request)
        since_ms = int(time.time() * 1000) - 86_400_000
        rows = []
        if sqlite:
            async for event in sqlite.query(
                AuditFilter(
                    since_ms=since_ms,
                    upstream=upstream,
                    action=action,
                    session_id=session_id,
                    limit=cfg.dashboard.page_size,
                )
            ):
                rows.append(event)
        return tmpl(
            request,
            "events.html",
            {
                "title": "Events",
                "events": rows,
                "upstream": upstream,
                "action": action,
                "session_id": session_id,
            },
        )

    @app.get("/sessions", response_class=HTMLResponse)
    async def sessions_view(request: Request):
        require_email(request)
        session_rows = await sqlite.list_sessions(cfg.dashboard.page_size) if sqlite else []
        for row in session_rows:
            row["marks"] = taint.mark_count(str(row["session_id"]))
        return tmpl(request, "sessions.html", {"title": "Sessions", "sessions": session_rows})

    @app.get("/workmap", response_class=HTMLResponse)
    async def workmap_view(request: Request, session_id: str | None = None):
        require_email(request)
        session_rows = await sqlite.list_sessions(cfg.dashboard.page_size) if sqlite else []
        chosen = session_id
        if not chosen and session_rows:
            chosen = str(session_rows[0]["session_id"])
        wm = None
        if sqlite and chosen:
            events = await sqlite.events_for_session(chosen)
            wm = build_workmap(chosen, events, taint.mark_count(chosen))
        return tmpl(
            request,
            "workmap.html",
            {"title": "Workmap", "sessions": session_rows, "workmap": wm},
        )

    # ---------- tokens ----------

    @app.get("/tokens", response_class=HTMLResponse)
    async def tokens_list(request: Request):
        email = require_email(request)
        items = tokens_mod.list_for(state_conn, email)
        return tmpl(request, "tokens.html", {"title": "API tokens", "tokens": items, "fresh": None})

    @app.post("/tokens", response_class=HTMLResponse)
    async def tokens_create(request: Request, label: str = Form("")):
        email = require_email(request)
        issued = tokens_mod.mint(state_conn, email, label)
        items = tokens_mod.list_for(state_conn, email)
        return tmpl(
            request,
            "tokens.html",
            {"title": "API tokens", "tokens": items, "fresh": issued.raw, "fresh_label": issued.label},
        )

    @app.post("/tokens/revoke")
    async def tokens_revoke(request: Request, token_hash: str = Form(...)):
        email = require_email(request)
        tokens_mod.revoke(state_conn, token_hash, email)
        return RedirectResponse(url=f"{cfg.dashboard.path.rstrip('/')}/tokens", status_code=303)

    @app.get("/connect", response_class=HTMLResponse)
    async def connect(request: Request):
        email = require_email(request)
        items = tokens_mod.list_for(state_conn, email)
        live = [t for t in items if t["revoked_at"] is None]
        bind_host = cfg.proxy.host if cfg.proxy.host not in ("0.0.0.0", "::") else "localhost"
        return tmpl(
            request,
            "connect.html",
            {
                "title": "Connect a client",
                "live_tokens": live,
                "proxy_url": f"http://{bind_host}:{cfg.proxy.port}/",
            },
        )

    # ---------- api + misc (same shape as before) ----------

    @app.get("/features", response_class=HTMLResponse)
    async def features(request: Request):
        require_email(request)
        return tmpl(request, "features.html", {"title": "Features"})

    @app.post("/compact")
    async def compact(request: Request, session_id: str | None = None):
        require_email_or_token(request)
        sid = session_id or request.headers.get("Mcp-Session-Id") or "default"
        text = (await request.body()).decode("utf-8", errors="replace")
        body, n = compact_text(sid, text)
        return PlainTextResponse(
            body,
            headers={"X-Sluice-Replaced": str(n), "Mcp-Session-Id": sid},
        )

    @app.get("/health")
    async def health():
        return {"status": "ok", "dashboard": True, "mailer": "smtp" if mailer.is_real() else "stdout"}

    @app.get("/api/overview")
    async def api_overview(request: Request):
        require_email(request)
        stats = await sqlite.stats_last_24h() if sqlite else {}
        return JSONResponse(stats)

    return app
