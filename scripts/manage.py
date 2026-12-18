"""Cross-platform task runner for HospitalShield: setup, seed, dev, test, lint, demo, clean."""

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "backend"
FRONTEND = ROOT / "frontend"


def venv_python() -> Path:
    if os.name == "nt":
        return BACKEND / ".venv" / "Scripts" / "python.exe"
    return BACKEND / ".venv" / "bin" / "python"


def run(cmd: list[str], cwd: Path) -> None:
    print(f"+ {' '.join(cmd)} (cwd={cwd})")
    subprocess.run(cmd, cwd=str(cwd), check=True)


def cmd_setup() -> None:
    vpy = venv_python()
    if not vpy.exists():
        run([sys.executable, "-m", "venv", "--without-pip", str(BACKEND / ".venv")], ROOT)
    run([sys.executable, "-m", "pip", "--python", str(vpy), "install", "-r", "requirements-dev.txt"], BACKEND)
    npm = "npm.cmd" if os.name == "nt" else "npm"
    run([npm, "install"], FRONTEND)
    cmd_seed()


def cmd_seed() -> None:
    vpy = str(venv_python())
    run([vpy, "-m", "alembic", "upgrade", "head"], BACKEND)
    run([vpy, "-m", "app.seed"], BACKEND)


def cmd_dev() -> None:
    vpy = str(venv_python())
    npm = "npm.cmd" if os.name == "nt" else "npm"
    be = subprocess.Popen([vpy, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"], cwd=str(BACKEND))
    fe = subprocess.Popen([npm, "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173"], cwd=str(FRONTEND))
    print("HospitalShield running -> Frontend: http://127.0.0.1:5173 | Backend: http://127.0.0.1:8000/docs")
    try:
        while True:
            if be.poll() is not None or fe.poll() is not None:
                break
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping HospitalShield servers...")
    finally:
        for proc in (be, fe):
            if proc.poll() is None:
                proc.terminate()


def cmd_lint() -> None:
    vpy = str(venv_python())
    npm = "npm.cmd" if os.name == "nt" else "npm"
    run([vpy, "-m", "ruff", "check", "app", "tests"], BACKEND)
    run([vpy, "-m", "mypy", "app"], BACKEND)
    run([npm, "run", "typecheck"], FRONTEND)
    run([npm, "run", "lint"], FRONTEND)


def cmd_test() -> None:
    vpy = str(venv_python())
    npm = "npm.cmd" if os.name == "nt" else "npm"
    run([vpy, "-m", "pytest", "-v"], BACKEND)
    run([npm, "run", "typecheck"], FRONTEND)
    run([npm, "run", "lint"], FRONTEND)
    run(["npx", "vitest", "run", "--pool=forks"], FRONTEND)
    run([npm, "run", "build"], FRONTEND)


def cmd_demo() -> None:
    vpy = str(venv_python())
    run([vpy, str(ROOT / "scripts" / "run_simulations.py")], ROOT)


def cmd_clean() -> None:
    targets = [
        BACKEND / ".pytest_cache",
        BACKEND / ".mypy_cache",
        BACKEND / ".ruff_cache",
        BACKEND / "data",
        FRONTEND / "dist",
    ]
    for t in targets:
        if t.exists():
            shutil.rmtree(t, ignore_errors=True)
            print(f"Removed {t}")


def main() -> None:
    parser = argparse.ArgumentParser(description="HospitalShield cross-platform management CLI")
    parser.add_argument("action", choices=["setup", "seed", "dev", "lint", "test", "demo", "clean"])
    args = parser.parse_args()
    {
        "setup": cmd_setup,
        "seed": cmd_seed,
        "dev": cmd_dev,
        "lint": cmd_lint,
        "test": cmd_test,
        "demo": cmd_demo,
        "clean": cmd_clean,
    }[args.action]()


if __name__ == "__main__":
    main()
