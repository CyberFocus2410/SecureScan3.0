"""Disposable local stack (Mock OIDC IdP + FastAPI backend + Vite dev proxy) for WO-02.6 e2e."""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlparse

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = ROOT / "frontend"
BACKEND_DIR = ROOT / "backend"
IDP_PORT = 19001
API_PORT = 18000
UI_PORT = 4173
ISSUER = f"http://127.0.0.1:{IDP_PORT}"

_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUBLIC_NUMS = _PRIVATE_KEY.public_key().public_numbers()


def _b64u(val: int) -> str:
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


_JWKS = {
    "keys": [
        {
            "kty": "RSA",
            "kid": "e2e-key-1",
            "use": "sig",
            "alg": "RS256",
            "n": _b64u(_PUBLIC_NUMS.n),
            "e": _b64u(_PUBLIC_NUMS.e),
        }
    ]
}
_CODES: dict[str, dict[str, str]] = {}


class MockOidcHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/.well-known/openid-configuration":
            self._json(200, {
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/token",
                "jwks_uri": f"{ISSUER}/jwks.json",
            })
            return
        if parsed.path == "/jwks.json":
            self._json(200, _JWKS)
            return
        if parsed.path == "/authorize":
            qs = parse_qs(parsed.query)
            state = qs.get("state", [""])[0]
            nonce = qs.get("nonce", [""])[0]
            default_redirect = f"http://127.0.0.1:{UI_PORT}/auth/callback"
            raw_redirect = qs.get("redirect_uri", [default_redirect])[0].replace("\r", "").replace("\n", "")
            r_parsed = urlparse(raw_redirect)
            redirect_uri = (
                raw_redirect
                if r_parsed.scheme == "http" and r_parsed.netloc == f"127.0.0.1:{UI_PORT}" and r_parsed.path == "/auth/callback"
                else default_redirect
            )
            code = f"e2e-code-{int(time.time() * 1000)}"
            _CODES[code] = {"nonce": nonce}
            sep = "&" if "?" in redirect_uri else "?"
            loc = f"{redirect_uri}{sep}{urlencode({'code': code, 'state': state})}"
            self.send_response(302)
            self.send_header("Location", loc)
            self.end_headers()
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/token":
            self._json(404, {"error": "not_found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        form = parse_qs(body)
        code = form.get("code", [""])[0]
        entry = _CODES.pop(code, None)
        if entry is None:
            self._json(400, {"error": "invalid_grant"})
            return
        now = int(time.time())
        id_token = jwt.encode(
            {
                "iss": ISSUER,
                "sub": "e2e-user-sub-1",
                "aud": "securescan-e2e",
                "exp": now + 600,
                "iat": now,
                "nonce": entry["nonce"],
                "name": "E2E Security Lead",
                "email": "e2e@securescan.example",
            },
            _PRIVATE_KEY,
            algorithm="RS256",
            headers={"kid": "e2e-key-1"},
        )
        self._json(200, {"access_token": "e2e-access", "token_type": "Bearer", "id_token": id_token})


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="securescan_e2e_"))
    db_path = tmp_dir / "e2e.db"
    env = os.environ.copy()
    env.update({
        "ENVIRONMENT": "test",
        "DATABASE_URL": f"sqlite:///{db_path.as_posix()}",
        "OIDC_ENABLED": "true",
        "OIDC_ISSUER": ISSUER,
        "OIDC_CLIENT_ID": "securescan-e2e",
        "OIDC_CLIENT_SECRET": "e2e-test-only-secret",
        "OIDC_REDIRECT_URI": f"http://127.0.0.1:{UI_PORT}/auth/callback",
        "OIDC_ALLOW_INSECURE_HTTP_LOCALHOST": "true",
        "OIDC_AUTO_PROVISION_USERS": "true",
        "SESSION_COOKIE_SECURE": "false",
        "CORS_ORIGINS": json.dumps([f"http://127.0.0.1:{UI_PORT}", f"http://localhost:{UI_PORT}"]),
        "RATE_LIMIT_ENABLED": "false",
        "VITE_API_PROXY_TARGET": f"http://127.0.0.1:{API_PORT}",
    })

    idp = ThreadingHTTPServer(("127.0.0.1", IDP_PORT), MockOidcHandler)
    threading.Thread(target=idp.serve_forever, daemon=True).start()

    py = str(ROOT / ".venv" / "Scripts" / "python.exe")
    subprocess.run([py, "-m", "alembic", "upgrade", "head"], cwd=BACKEND_DIR, env=env, check=True)

    api_proc = subprocess.Popen(
        [py, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(API_PORT)],
        cwd=BACKEND_DIR,
        env=env,
    )
    vite_cmd = "npx.cmd" if os.name == "nt" else "npx"
    ui_proc = subprocess.Popen(
        [vite_cmd, "vite", "--host", "127.0.0.1", "--port", str(UI_PORT)],
        cwd=FRONTEND_DIR,
        env=env,
    )
    try:
        while api_proc.poll() is None and ui_proc.poll() is None:
            time.sleep(0.5)
        return 1
    finally:
        for p in (ui_proc, api_proc):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        idp.shutdown()
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
