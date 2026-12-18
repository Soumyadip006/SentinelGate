"""Direct single-file launcher for SentinelGate (VS Code Run button compatible).

Uses only the Python standard library so it works whether VS Code invokes the
global Python interpreter or ``backend/.venv/Scripts/python.exe``.
"""

from __future__ import annotations
import argparse
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path


def _load_dotenv(env_path: Path) -> dict[str, str]:
    """Load simple KEY=VALUE lines from .env into a child environment dictionary."""
    child_env = os.environ.copy()
    if not env_path.exists():
        return child_env
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        k = key.strip()
        v = value.strip().strip('"').strip("'")
        if k:
            child_env.setdefault(k, v)
    return child_env

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
FRONTEND_DIR = ROOT_DIR / "frontend"


def _resolve_venv_python() -> Path:
    """Locate the backend virtual environment Python executable."""
    win_python = BACKEND_DIR / ".venv" / "Scripts" / "python.exe"
    if win_python.exists():
        return win_python
    posix_python = BACKEND_DIR / ".venv" / "bin" / "python"
    if posix_python.exists():
        return posix_python
    return win_python


def _wait_for_url(url: str, timeout_s: float = 15.0) -> bool:
    """Poll an HTTP endpoint briefly until it responds or timeout expires."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if 200 <= resp.status < 500:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.35)
    return False


def _stop_process_tree(proc: subprocess.Popen[bytes] | None) -> None:
    """Terminate a process and all of its child processes cleanly."""
    if proc is None or proc.poll() is not None:
        return
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def validate_environment() -> Path:
    """Verify backend venv and frontend node_modules exist before launching."""
    venv_python = _resolve_venv_python()
    if not venv_python.exists():
        raise FileNotFoundError(
            f"Backend virtual environment not found at '{venv_python}'.\n"
            "Run: python -m venv backend\\.venv; .\\backend\\.venv\\Scripts\\pip.exe install -r backend\\requirements.txt"
        )

    node_modules = FRONTEND_DIR / "node_modules"
    if not node_modules.exists():
        raise FileNotFoundError(
            f"Frontend dependencies not found at '{node_modules}'.\n"
            "Run: Set-Location frontend; npm install"
        )
    return venv_python


def main() -> int:
    parser = argparse.ArgumentParser(description="Launch SentinelGate backend and frontend.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate environment paths without starting servers.",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the browser after startup.",
    )
    args = parser.parse_args()

    try:
        venv_python = validate_environment()
    except FileNotFoundError as exc:
        print(f"[SentinelGate] Setup error: {exc}", file=sys.stderr)
        return 1

    if args.check:
        print(f"[SentinelGate] Environment OK (venv={venv_python}, frontend={FRONTEND_DIR})")
        return 0

    print("=" * 60)
    print("  SENTINELGATE // LLM GUARDRAILS FIREWALL")
    print("=" * 60)
    print("Starting FastAPI backend -> http://localhost:8000")
    print("Starting Vite frontend   -> http://localhost:5173")
    print("Press Ctrl+C in the terminal to stop both services.\n")

    npm_executable = "npm.cmd" if sys.platform == "win32" else "npm"
    launch_env = _load_dotenv(ROOT_DIR / ".env")
    backend_proc: subprocess.Popen[bytes] | None = None
    frontend_proc: subprocess.Popen[bytes] | None = None

    try:
        backend_proc = subprocess.Popen(
            [
                str(venv_python),
                "-m",
                "uvicorn",
                "main:app",
                "--host",
                "0.0.0.0",
                "--port",
                "8000",
                "--reload",
            ],
            cwd=str(BACKEND_DIR),
            env=launch_env,
        )

        frontend_proc = subprocess.Popen(
            [npm_executable, "run", "dev", "--", "--port", "5173"],
            cwd=str(FRONTEND_DIR),
            env=launch_env,
        )

        if not args.no_browser:
            _wait_for_url("http://127.0.0.1:8000/health", timeout_s=15.0)
            _wait_for_url("http://127.0.0.1:5173", timeout_s=10.0)
            webbrowser.open("http://localhost:5173")

        while backend_proc.poll() is None and frontend_proc.poll() is None:
            time.sleep(0.5)

        return 0
    except KeyboardInterrupt:
        print("\n[SentinelGate] Interrupt received, shutting down...")
        return 0
    finally:
        _stop_process_tree(frontend_proc)
        _stop_process_tree(backend_proc)
        print("[SentinelGate] All services stopped.")


if __name__ == "__main__":
    raise SystemExit(main())
