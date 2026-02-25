import hashlib
import hmac
import os
from pathlib import Path
from typing import Any

import orjson
import yaml
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse

from ..services import GeminiClientPool
from ..utils import g_config
from ..utils.config import CONFIG_PATH, GeminiClientSettings

router = APIRouter()
SESSION_COOKIE = "admin_session"


def _read_dotenv_value(key: str) -> str | None:
    env_path = Path(".env")
    if not env_path.exists():
        return None
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() != key:
                continue
            value = v.strip().strip("'").strip('"')
            return value or None
    except Exception:
        return None
    return None


def _admin_password() -> str | None:
    value = os.getenv("ADMIN_PASSWORD")
    if not value:
        value = _read_dotenv_value("ADMIN_PASSWORD")
    if value is None:
        return None
    value = value.strip()
    return value or None


def _session_token(password: str) -> str:
    return hashlib.sha256(f"admin:{password}".encode("utf-8")).hexdigest()


def _authed(request: Request) -> bool:
    password = _admin_password()
    if not password:
        return False
    cookie = request.cookies.get(SESSION_COOKIE)
    if not cookie:
        return False
    return hmac.compare_digest(cookie, _session_token(password))


def _require_auth(request: Request) -> None:
    if not _admin_password():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ADMIN_PASSWORD is not configured",
        )
    if not _authed(request):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized",
        )


def _write_config() -> None:
    path = Path(os.getenv("CONFIG_PATH", CONFIG_PATH))
    path.parent.mkdir(parents=True, exist_ok=True)
    dumped = g_config.model_dump(mode="python")
    with path.open("w", encoding="utf-8") as f:
        yaml.safe_dump(dumped, f, sort_keys=False, allow_unicode=False)


def _clients_payload() -> list[dict[str, Any]]:
    return [client.model_dump(mode="json") for client in g_config.gemini.clients]


def _login_page_html() -> str:
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Gemini Admin Login</title>
  <style>
    :root { --bg:#f4f6f8; --card:#ffffff; --text:#14171a; --muted:#5b6570; --accent:#166534; --line:#d7dde5; }
    body { margin:0; font-family: "Segoe UI", sans-serif; background:linear-gradient(160deg,#eef2f5,#f8fafc); color:var(--text); }
    .wrap { min-height:100vh; display:flex; align-items:center; justify-content:center; padding:24px; }
    .card { width:100%; max-width:420px; background:var(--card); border:1px solid var(--line); border-radius:14px; padding:24px; box-shadow:0 10px 30px rgba(16,24,40,.08); }
    h1 { margin:0 0 8px; font-size:22px; }
    p { margin:0 0 16px; color:var(--muted); font-size:14px; }
    input { width:100%; box-sizing:border-box; border:1px solid var(--line); border-radius:10px; padding:12px; font-size:14px; }
    button { margin-top:12px; width:100%; border:0; border-radius:10px; background:var(--accent); color:#fff; padding:11px; font-weight:600; cursor:pointer; }
    .err { color:#b42318; margin-top:10px; min-height:20px; font-size:13px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>Admin Login</h1>
      <p>Set ADMIN_PASSWORD in env or .env</p>
      <input id="password" type="password" placeholder="ADMIN_PASSWORD" />
      <button onclick="login()">Login</button>
      <div id="err" class="err"></div>
    </div>
  </div>
  <script>
    async function login() {
      const password = document.getElementById('password').value;
      const err = document.getElementById('err');
      err.textContent = '';
      const res = await fetch('/admin/login', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ password })
      });
      if (res.ok) { location.href = '/admin'; return; }
      let msg = 'Login failed';
      try { const j = await res.json(); if (j.detail) msg = j.detail; } catch {}
      err.textContent = msg;
    }
  </script>
</body>
</html>"""


def _panel_page_html() -> str:
    clients_json = orjson.dumps(_clients_payload()).decode("utf-8")
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Gemini Client Admin</title>
  <style>
    :root {{ --bg:#f7fafc; --card:#fff; --line:#d9e0e8; --text:#0f172a; --muted:#5b6777; --accent:#1d4ed8; --danger:#b42318; --ok:#166534; }}
    body {{ margin:0; font-family:"Segoe UI",sans-serif; background:radial-gradient(circle at top,#ebf4ff,#f8fafc 48%); color:var(--text); }}
    .page {{ max-width:1200px; margin:0 auto; padding:24px; }}
    .head {{ display:flex; gap:12px; align-items:center; justify-content:space-between; margin-bottom:16px; }}
    h1 {{ margin:0; font-size:24px; }}
    .muted {{ color:var(--muted); font-size:13px; }}
    .panel {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:14px; box-shadow:0 10px 30px rgba(16,24,40,.06); overflow:auto; }}
    table {{ border-collapse:collapse; width:100%; min-width:980px; }}
    th,td {{ border-bottom:1px solid var(--line); text-align:left; padding:8px; vertical-align:top; }}
    th {{ font-size:13px; color:var(--muted); }}
    input {{ width:100%; box-sizing:border-box; border:1px solid var(--line); border-radius:8px; padding:8px; font-size:13px; }}
    .actions {{ display:flex; gap:8px; margin-top:12px; }}
    button {{ border:0; border-radius:10px; padding:9px 14px; cursor:pointer; font-weight:600; }}
    .primary {{ background:var(--accent); color:#fff; }}
    .ghost {{ background:#eef2ff; color:#1e3a8a; }}
    .danger {{ background:#fee4e2; color:var(--danger); }}
    #msg {{ min-height:20px; margin-top:8px; font-size:13px; color:var(--ok); }}
    .row-del {{ white-space:nowrap; }}
  </style>
</head>
<body>
  <div class="page">
    <div class="head">
      <div>
        <h1>Gemini Multi-Client Admin</h1>
        <div class="muted">Use one <code>proxy</code> field per client. Supported: <code>http://</code> and <code>socks5://</code>.</div>
      </div>
      <button class="danger" onclick="logout()">Logout</button>
    </div>
    <div class="panel">
      <table id="clientTable">
        <thead>
          <tr>
            <th style="width:120px;">id</th>
            <th>secure_1psid</th>
            <th>secure_1psidts</th>
            <th style="width:300px;">proxy</th>
            <th style="width:90px;">delete</th>
          </tr>
        </thead>
        <tbody id="tbody"></tbody>
      </table>
      <div class="actions">
        <button class="ghost" onclick="addRow()">Add Client</button>
        <button class="primary" onclick="save()">Save and Reload</button>
      </div>
      <div id="msg"></div>
    </div>
  </div>
  <script>
    const clients = {clients_json};

    function rowTemplate(c={{}}) {{
      return `
        <tr>
          <td><input data-k="id" value="${{c.id || ''}}" placeholder="client-id" /></td>
          <td><input data-k="secure_1psid" value="${{c.secure_1psid || ''}}" placeholder="1PSID" /></td>
          <td><input data-k="secure_1psidts" value="${{c.secure_1psidts || ''}}" placeholder="1PSIDTS" /></td>
          <td><input data-k="proxy" value="${{c.proxy || c.socks5_proxy || c.http_proxy || ''}}" placeholder="http://127.0.0.1:7890 or socks5://127.0.0.1:1080" /></td>
          <td class="row-del"><button class="danger" onclick="this.closest('tr').remove()">Delete</button></td>
        </tr>`;
    }}

    function render() {{
      const tbody = document.getElementById('tbody');
      tbody.innerHTML = clients.map(c => rowTemplate(c)).join('');
      if (!clients.length) addRow();
    }}

    function addRow() {{
      document.getElementById('tbody').insertAdjacentHTML('beforeend', rowTemplate());
    }}

    function collectRows() {{
      const rows = Array.from(document.querySelectorAll('#tbody tr'));
      return rows.map(row => {{
        const out = {{}};
        row.querySelectorAll('input[data-k]').forEach(inp => {{
          out[inp.dataset.k] = inp.value.trim();
        }});
        if (!out.proxy) out.proxy = null;
        return out;
      }}).filter(c => c.id || c.secure_1psid || c.secure_1psidts);
    }}

    async function save() {{
      const msg = document.getElementById('msg');
      msg.style.color = '#5b6777';
      msg.textContent = 'Saving...';
      const body = {{ clients: collectRows() }};
      const res = await fetch('/admin/api/clients', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify(body)
      }});
      const data = await res.json().catch(() => ({{}}));
      if (!res.ok) {{
        msg.style.color = '#b42318';
        msg.textContent = data.detail || 'Save failed';
        return;
      }}
      msg.style.color = '#166534';
      msg.textContent = `Saved. client count: ${{data.count}}`;
    }}

    async function logout() {{
      await fetch('/admin/logout', {{ method: 'POST' }});
      location.href = '/admin';
    }}

    render();
  </script>
</body>
</html>"""


@router.get("/admin", include_in_schema=False)
async def admin_page(request: Request):
    if not _admin_password():
        return HTMLResponse(
            "<h3>ADMIN_PASSWORD not set</h3><p>Set ADMIN_PASSWORD in env or .env and restart.</p>",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    if not _authed(request):
        return HTMLResponse(_login_page_html())
    return HTMLResponse(_panel_page_html())


@router.post("/admin/login", include_in_schema=False)
async def admin_login(request: Request):
    password = _admin_password()
    if not password:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ADMIN_PASSWORD is not configured",
        )
    body = await request.json()
    candidate = str(body.get("password", ""))
    if not hmac.compare_digest(candidate, password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Wrong password")

    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        key=SESSION_COOKIE,
        value=_session_token(password),
        httponly=True,
        samesite="lax",
    )
    return resp


@router.post("/admin/logout", include_in_schema=False)
async def admin_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE)
    return resp


@router.get("/admin/api/clients", include_in_schema=False)
async def get_clients(request: Request):
    _require_auth(request)
    return {"clients": _clients_payload()}


@router.post("/admin/api/clients", include_in_schema=False)
async def set_clients(request: Request):
    _require_auth(request)
    body = await request.json()
    raw_clients = body.get("clients", [])
    if not isinstance(raw_clients, list):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="clients must be a list")

    new_clients: list[GeminiClientSettings] = []
    for index, raw in enumerate(raw_clients):
        if not isinstance(raw, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"clients[{index}] must be an object",
            )
        try:
            new_clients.append(GeminiClientSettings(**raw))
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"clients[{index}] invalid: {exc}",
            ) from exc

    if not new_clients:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="At least one client is required"
        )

    old_clients = [client.model_copy(deep=True) for client in g_config.gemini.clients]
    try:
        g_config.gemini.clients = new_clients
        _write_config()
        GeminiClientPool.reset_instance()
        pool = GeminiClientPool()
        await pool.init()
    except Exception as exc:
        g_config.gemini.clients = old_clients
        try:
            _write_config()
            GeminiClientPool.reset_instance()
            rollback_pool = GeminiClientPool()
            await rollback_pool.init()
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to apply clients: {exc}",
        ) from exc

    return {"ok": True, "count": len(new_clients)}
