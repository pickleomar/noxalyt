"""Normal local launcher: load root .env, validate, and run the API + SPA."""

from __future__ import annotations

import argparse
import os
import sys

from apps.api.config import ROOT, env_path, load_env_file


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m apps.api",
        description="Run the Noxalyt analyst API and built web console.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate configuration and exit without starting the server",
    )
    args = parser.parse_args(argv)

    try:
        load_env_file(ROOT / ".env")
    except (OSError, ValueError) as exc:
        print(f"Noxalyt configuration error in .env: {exc}", file=sys.stderr)
        return 2
    os.chdir(ROOT)

    host = os.environ.get("NOXALYT_HOST", "127.0.0.1").strip() or "127.0.0.1"
    if any(char.isspace() for char in host):
        print("Noxalyt configuration error: NOXALYT_HOST must be a hostname or address.", file=sys.stderr)
        return 2
    port_raw = os.environ.get("NOXALYT_PORT", "8001").strip() or "8001"
    try:
        port = int(port_raw)
    except ValueError:
        print("Noxalyt configuration error: NOXALYT_PORT must be an integer.", file=sys.stderr)
        return 2
    if not 1 <= port <= 65535:
        print("Noxalyt configuration error: NOXALYT_PORT must be between 1 and 65535.", file=sys.stderr)
        return 2
    log_level = os.environ.get("NOXALYT_LOG_LEVEL", "info").strip().lower() or "info"
    if log_level not in {"critical", "error", "warning", "info", "debug", "trace"}:
        print(
            "Noxalyt configuration error: NOXALYT_LOG_LEVEL must be critical, error, warning, info, debug, or trace.",
            file=sys.stderr,
        )
        return 2

    web_dir = env_path("NOXALYT_WEB_DIR", ROOT / "apps/web/dist")
    if not (web_dir / "index.html").is_file():
        print(
            "Noxalyt startup configuration error: built frontend not found. "
            "Run `npm --prefix apps/web run build` or set NOXALYT_WEB_DIR.",
            file=sys.stderr,
        )
        return 2

    try:
        from apps.api.main import create_app

        app = create_app()
    except Exception as exc:  # noqa: BLE001 - show an actionable local startup error
        print(f"Noxalyt startup configuration error: {exc}", file=sys.stderr)
        return 2

    manager = getattr(app.state, "serving_manager", None)
    profile_text = manager.current().profile_id if manager is not None else "legacy"
    if args.check:
        print("Noxalyt configuration OK.")
        print(f"Active inference profile: {profile_text}")
        print(f"Console URL: http://{host}:{port}")
        return 0

    print(f"Noxalyt console listening on http://{host}:{port} (profile: {profile_text})")
    import uvicorn

    uvicorn.run(app, host=host, port=port, log_level=log_level)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
