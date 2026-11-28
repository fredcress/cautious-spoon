"""Command line: `python -m filigrane [serve|adduser|users|reset-passphrase]`.

User management is CLI-only (run with `docker exec -it filigrane ...`), so the web UI
never offers account creation to anyone who can reach it.
"""

from __future__ import annotations

import argparse
import getpass
import sys

from .config import Config
from .store import UserError, UserStore


def _ask_new_passphrase() -> str:
    while True:
        first = getpass.getpass("New passphrase (min 12 chars): ")
        if first == getpass.getpass("Repeat: "):
            return first
        print("They do not match, try again.", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="filigrane")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("serve", help="run the web server (default)")
    add = sub.add_parser("adduser", help="create a user and an empty encrypted vault")
    add.add_argument("username")
    sub.add_parser("users", help="list usernames")
    reset = sub.add_parser("reset-passphrase", help="set a new passphrase using the recovery code")
    reset.add_argument("username")
    args = parser.parse_args(argv)
    cfg = Config.from_env()

    if args.cmd in (None, "serve"):
        import uvicorn

        uvicorn.run(
            "filigrane.app:create_app",
            factory=True,
            host=cfg.host,
            port=cfg.port,
            proxy_headers=True,
            forwarded_allow_ips=cfg.forwarded_allow_ips,
            server_header=False,
            date_header=False,
            access_log=cfg.access_log,
        )
        return 0

    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    users = UserStore(cfg)
    try:
        if args.cmd == "users":
            print("\n".join(users.list_users()) or "(no users)")
        elif args.cmd == "adduser":
            code = users.create_user(args.username, _ask_new_passphrase())
            print(f"\nUser {args.username!r} created.\n")
            print("RECOVERY CODE – write it down and keep it offline. It is shown only once and is")
            print("the only way back into this vault if the passphrase is forgotten:\n")
            print(f"    {code}\n")
        elif args.cmd == "reset-passphrase":
            code = getpass.getpass("Recovery code: ")
            users.reset_with_recovery(args.username.lower(), code, _ask_new_passphrase())
            print("Passphrase reset. Restart the container to end any open sessions.")
    except UserError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
