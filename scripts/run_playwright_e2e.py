"""Isolated end-to-end Playwright test runner starting temp backend + frontend servers."""

import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "backend"
FRONTEND = ROOT / "frontend"


def _venv_python() -> str:
    if os.name == "nt":
        return str(BACKEND / ".venv" / "Scripts" / "python.exe")
    return str(BACKEND / ".venv" / "bin" / "python")


def _wait_http(url: str, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if 200 <= resp.status < 500:
                    return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {url}")


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        env = os.environ.copy()
        env["DATABASE_URL"] = f"sqlite:///{tmp_path / 'e2e.db'}"
        env["VAULT_STORAGE_DIR"] = str(tmp_path / "vault")
        env["BACKUP_STORAGE_DIR"] = str(tmp_path / "backups")
        env["AUDIT_MIRROR_PATH"] = str(tmp_path / "audit" / "chain.jsonl")
        env["VITE_PROXY_TARGET"] = "http://127.0.0.1:8018"
        env["E2E_BASE_URL"] = "http://127.0.0.1:5179"

        vpy = _venv_python()
        subprocess.run([vpy, "-m", "alembic", "upgrade", "head"], cwd=str(BACKEND), env=env, check=True)
        subprocess.run([vpy, "-m", "app.seed"], cwd=str(BACKEND), env=env, check=True)

        be = subprocess.Popen(
            [vpy, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8018"],
            cwd=str(BACKEND),
            env=env,
        )
        npm = "npm.cmd" if os.name == "nt" else "npm"
        fe = subprocess.Popen(
            [npm, "run", "dev", "--", "--host", "127.0.0.1", "--port", "5179"],
            cwd=str(FRONTEND),
            env=env,
        )
        try:
            _wait_http("http://127.0.0.1:8018/api/v1/health", timeout=30.0)
            _wait_http("http://127.0.0.1:5179/", timeout=30.0)
            npx = "npx.cmd" if os.name == "nt" else "npx"
            res = subprocess.run([npx, "playwright", "test"], cwd=str(FRONTEND), env=env)
            return res.returncode
        finally:
            for p in (fe, be):
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()


if __name__ == "__main__":
    raise SystemExit(main())
