"""Administer the team-mode database.

  python manage.py add-user alice                 prompts for a password (or pipe one with --password-stdin)
  python manage.py set-password alice             resets it and signs the user out everywhere
  python manage.py delete-user alice
  python manage.py list-users
  python manage.py create-workspace "Prod servers" --owner alice
  python manage.py set-member "Prod servers" bob editor      roles: viewer, editor, owner, none (removes)
  python manage.py list-members "Prod servers"
  python manage.py backup backups/ [--keep 14]    consistent online copy; safe while the server runs

Uses --db, else $TRIAGE_DB_PATH, else data/local/workspaces.sqlite3 (the server's default).
Restore a backup by stopping the server and copying the backup file over the database file.
"""
import argparse
import getpass
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from inventory_store import InventoryStore  # noqa: E402


def password(args):
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Password (10+ characters): ")
    if first != getpass.getpass("Repeat password: "):
        sys.exit("Passwords did not match.")
    return first


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=os.environ.get("TRIAGE_DB_PATH", str(ROOT / "data/local/workspaces.sqlite3")))
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("add-user", "set-password"):
        c = sub.add_parser(name)
        c.add_argument("username")
        c.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    sub.add_parser("delete-user").add_argument("username")
    sub.add_parser("list-users")
    c = sub.add_parser("create-workspace")
    c.add_argument("name")
    c.add_argument("--owner", required=True)
    c = sub.add_parser("set-member")
    c.add_argument("workspace")
    c.add_argument("username")
    c.add_argument("role", choices=("viewer", "editor", "owner", "none"))
    sub.add_parser("list-members").add_argument("workspace")
    c = sub.add_parser("backup")
    c.add_argument("directory")
    c.add_argument("--keep", type=int, default=14)
    sub.add_parser("verify-backup").add_argument("directory")
    args = p.parse_args(argv)

    store = InventoryStore(Path(args.db))
    try:
        if args.cmd == "add-user":
            store.add_user(args.username, password(args))
            print(f"Created user {args.username}. Add them to a workspace with create-workspace or set-member.")
        elif args.cmd == "set-password":
            store.set_password(args.username, password(args))
            print(f"Password changed for {args.username}; their sessions were signed out.")
        elif args.cmd == "delete-user":
            store.delete_user(args.username)
            print(f"Deleted {args.username}.")
        elif args.cmd == "list-users":
            for u in store.users():
                print(f"{u['username']:24} created {u['created']}  workspaces {u['workspaces']}")
        elif args.cmd == "create-workspace":
            with store.connect() as db:
                row = db.execute("SELECT id FROM users WHERE username = ?", (args.owner,)).fetchone()
            if row is None:
                sys.exit(f"No user named {args.owner!r}.")
            store.create_workspace(args.name, row[0])
            print(f"Created workspace {args.name!r} owned by {args.owner}.")
        elif args.cmd == "set-member":
            store.set_member(store.workspace_by_name(args.workspace), args.username, args.role)
            print(f"{args.username} is now {args.role} in {args.workspace!r}.")
        elif args.cmd == "list-members":
            for m in store.members(store.workspace_by_name(args.workspace)):
                print(f"{m['username']:24} {m['role']}")
        elif args.cmd == "backup":
            print(store.backup(args.directory, args.keep))
        elif args.cmd == "verify-backup":
            import json
            from operations import restore_rehearsal
            print(json.dumps(restore_rehearsal(Path(args.db), Path(args.directory)), indent=2))
    except ValueError as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    main()
