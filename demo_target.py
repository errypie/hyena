"""
Local demo staging application with realistic RBAC scenarios to verify RBAC-Atlas end-to-end:
- /api/v1/admin/users         -> BUG (BFLA): regular user can read all users!
- /api/v1/admin/settings      -> SAFE (Soft-403 trap): returns HTTP 200 with {"ok": false, "error": "Access denied"}
- /api/v1/admin/audit         -> SAFE (Hard 403): properly protected
- /api/v1/admin/export-audit  -> HIDDEN + BUG (BFLA): not linked in HTML/JS, discovered only via fuzzing!
- /api/v1/internal/debug-config -> BUG (UNAUTH): accessible even without cookies!
- /api/v1/public/currencies   -> SAFE (Public): reference data accessible to everyone
- /api/v1/profile             -> SAFE (Scoped): returns each user's own profile
- /api/v1/reports/export      -> 405 Method Not Allowed on GET (POST-only endpoint)

Run: python3 demo_target.py
"""
from typing import Optional

import uvicorn
from fastapi import Cookie, FastAPI, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

app = FastAPI(title="Demo Staging Portal")

ADMIN_TOKEN = "admin-secret-session-token"
USER_TOKEN = "regular-user-session-token"


def get_role(session: Optional[str]) -> str:
    if session == ADMIN_TOKEN:
        return "admin"
    if session == USER_TOKEN:
        return "user"
    return "unauth"


@app.get("/", response_class=HTMLResponse)
async def index(session: Optional[str] = Cookie(default=None)):
    role = get_role(session)
    admin_link = '<a href="/admin">Admin Panel</a>' if role == "admin" else ""
    return f"""
    <html>
      <head><title>Demo Staging Portal</title><script src="/static/app.js"></script></head>
      <body>
        <h1>Demo Staging Portal (Role: {role})</h1>
        <nav>
          <a href="/dashboard">Dashboard</a>
          <a href="/api/v1/public/currencies">Currencies</a>
          {admin_link}
        </nav>
      </body>
    </html>
    """


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(session: Optional[str] = Cookie(default=None)):
    role = get_role(session)
    if role == "unauth":
        return HTMLResponse("Please log in to view dashboard", status_code=401)
    return f"<html><body><h2>User Dashboard ({role})</h2><a href='/api/v1/profile'>My Profile</a></body></html>"


@app.get("/admin", response_class=HTMLResponse)
async def admin_panel(session: Optional[str] = Cookie(default=None)):
    role = get_role(session)
    if role != "admin":
        return HTMLResponse("Forbidden: admin only", status_code=403)
    return """
    <html><body>
      <h2>Admin Control Panel</h2>
      <ul>
        <li><a href="/api/v1/admin/users">Manage Users</a></li>
        <li><a href="/api/v1/admin/settings">System Settings</a></li>
        <li><a href="/api/v1/admin/audit">Audit Log</a></li>
      </ul>
    </body></html>
    """


@app.get("/static/app.js", response_class=PlainTextResponse)
async def app_js():
    return """
    // Frontend SPA routes
    async function loadProfile() { return fetch('/api/v1/profile'); }
    async function loadCurrencies() { return fetch('/api/v1/public/currencies'); }
    async function loadDebug() { return fetch('/api/v1/internal/debug-config'); }
    async function exportReport() { return fetch('/api/v1/reports/export', { method: 'POST' }); }
    """


@app.get("/api/v1/public/currencies")
async def public_currencies():
    return {"currencies": ["RUB", "USD", "EUR", "CNY"]}


@app.get("/api/v1/profile")
async def profile(session: Optional[str] = Cookie(default=None)):
    role = get_role(session)
    if role == "unauth":
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    if role == "admin":
        return {"user_id": 1, "username": "root_admin", "role": "admin", "email": "admin@company.local"}
    return {"user_id": 42, "username": "ivan.petrov", "role": "user", "email": "ivan@company.local"}


@app.get("/api/v1/admin/users")
async def admin_users(session: Optional[str] = Cookie(default=None)):
    # INTENTIONAL BUG (BFLA): checks only authentication, forgot to check role == 'admin'!
    role = get_role(session)
    if role == "unauth":
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    return {
        "total": 3,
        "users": [
            {"id": 1, "email": "admin@company.local", "role": "admin", "salary_band": "L7"},
            {"id": 42, "email": "ivan@company.local", "role": "user", "salary_band": "L4"},
            {"id": 99, "email": "cfo@company.local", "role": "finance_admin", "salary_band": "Exec"},
        ],
    }


@app.get("/api/v1/admin/settings")
async def admin_settings(session: Optional[str] = Cookie(default=None)):
    # INTENTIONAL SOFT-403 TRAP: returns HTTP 200 with error envelope for non-admin!
    role = get_role(session)
    if role != "admin":
        return JSONResponse({"ok": False, "error": "Access denied: requires admin role"}, status_code=200)
    return {"ok": True, "smtp_host": "smtp.internal.local", "feature_flags": {"billing_v2": True}}


@app.get("/api/v1/admin/audit")
async def admin_audit(session: Optional[str] = Cookie(default=None)):
    # PROPERLY PROTECTED: hard 403
    if get_role(session) != "admin":
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return {"events": [{"ts": "2026-12-16T09:00:00Z", "actor": "admin", "action": "rotate_keys"}]}


@app.get("/api/v1/admin/export-audit")
async def hidden_export_audit(session: Optional[str] = Cookie(default=None)):
    # HIDDEN FUZZABLE ROUTE + BFLA BUG: not linked anywhere in HTML or JS!
    if get_role(session) == "unauth":
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    return {
        "export_format": "csv",
        "rows": [
            "2026-12-16,admin,grant_superuser,user_99",
            "2026-12-16,admin,export_pii_dump,all_customers",
        ],
    }


@app.get("/api/v1/internal/debug-config")
async def internal_debug_config():
    # INTENTIONAL UNAUTH EXPOSURE BUG: accessible without any session cookie!
    return {
        "env": "staging",
        "db_host": "pg-staging-01.internal.local",
        "redis_url": "redis://redis-staging.internal:6379/0",
        "jwt_issuer": "auth.company.local",
    }


@app.post("/api/v1/reports/export")
async def export_reports_post(session: Optional[str] = Cookie(default=None)):
    if get_role(session) != "admin":
        return JSONResponse({"error": "Forbidden"}, status_code=403)
    return {"status": "queued", "job_id": "rep-991"}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8899)
