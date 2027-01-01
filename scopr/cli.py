# Copyright (c) 2026 Aleksandar Markovski (Markovski Systems)
# Licensed under the Business Source License 1.1. See LICENSE.
# Commercial use requires a separate licence from the Licensor.
"""Console entry point: ``scopr`` (serve) and ``scopr quickstart``.

Serving requires SCOPR_JWT_SECRET and SCOPR_ADMIN_KEY in the environment
(the server refuses to start without them). ``scopr quickstart`` needs
neither: it generates throwaway keys, boots a server on a free port with
a temp database, and walks the whole referee loop end to end.
"""
import argparse
import os
import sys

__version__ = "0.3.14"


def _serve(argv):
    parser = argparse.ArgumentParser(
        prog="scopr",
        description="Scopr — authority & claims layer of the Agent Referee. "
                    "With no subcommand, starts the server (requires "
                    "SCOPR_JWT_SECRET and SCOPR_ADMIN_KEY).",
        epilog="Subcommands: serve (default), quickstart "
               "(self-contained end-to-end demo; also needs witnesr). "
               "Examples: scopr --port 8000 | scopr quickstart")
    parser.add_argument("--host", default=os.getenv("SCOPR_HOST", "127.0.0.1"),
                        help="bind host (env SCOPR_HOST, default 127.0.0.1)")
    parser.add_argument("--port", type=int,
                        default=int(os.getenv("SCOPR_PORT", "8000")),
                        help="bind port (env SCOPR_PORT, default 8000)")
    parser.add_argument("--db", default=os.getenv("SCOPR_DB_PATH"),
                        help="SQLite database path (env SCOPR_DB_PATH; "
                             "default: scopr.db inside the package)")
    parser.add_argument("--version", action="version",
                        version=f"scopr {__version__}")
    args = parser.parse_args(argv)

    missing = [name for name in ("SCOPR_JWT_SECRET", "SCOPR_ADMIN_KEY")
               if not os.getenv(name)]
    if missing:
        print("scopr: refusing to start — set " + " and ".join(missing) +
              " first, e.g.:\n"
              "  export SCOPR_JWT_SECRET=\"$(python3 -c "
              "'import secrets; print(secrets.token_urlsafe(48))')\"\n"
              "  export SCOPR_ADMIN_KEY=\"$(python3 -c "
              "'import secrets; print(secrets.token_urlsafe(32))')\"\n"
              "Or run `scopr quickstart` for a zero-setup demo.",
              file=sys.stderr)
        return 2
    if args.db:
        # Must be set before scopr.server.main is imported (it reads the
        # env var at import time and creates the DB there).
        os.environ["SCOPR_DB_PATH"] = os.path.abspath(args.db)

    import uvicorn
    uvicorn.run("scopr.server.main:app", host=args.host, port=args.port)
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "quickstart":
        from scopr.quickstart import run_quickstart
        return run_quickstart(argv[1:])
    if argv and argv[0] == "serve":
        argv = argv[1:]
    return _serve(argv)


if __name__ == "__main__":
    sys.exit(main())
