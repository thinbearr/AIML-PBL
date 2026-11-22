"""SQLite persistence: one active inventory per workspace, atomic replacement across server processes, and (for
team mode) users, sessions and workspace membership.

Local mode: a workspace is created per browser and identified by an HTTP-only cookie (the workspace token).
Team mode:  users sign in; a session cookie maps to a user and that user's active workspace. Workspaces are
            shared through memberships with a role: viewer (read plans), editor (also replace the inventory),
            owner (also manage members).
Passwords are hashed with scrypt; only SHA-256 digests of session tokens are stored.
"""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path
from uuid import uuid4

ROLES = ("viewer", "editor", "owner")
SESSION_SECONDS = 12 * 3600
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}


class InventoryChanged(Exception):
    pass


class AuthError(Exception):
    """Bad credentials or an invalid/expired session (HTTP 401)."""


class Forbidden(Exception):
    """Signed in but the role does not allow this (HTTP 403)."""


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return f"scrypt${salt.hex()}${digest.hex()}"


def check_password(password, stored):
    try:
        scheme, salt, digest = stored.split("$")
    except (AttributeError, ValueError):
        return False
    if scheme != "scrypt":
        return False
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt)), stored)


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


# Spend the same scrypt work for unknown users so response time does not reveal which usernames exist.
_DUMMY = hash_password(secrets.token_hex(8))


class InventoryStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS workspace (
                token TEXT PRIMARY KEY, revision TEXT NOT NULL, recipe TEXT
            )""")
            columns = {r[1] for r in db.execute("PRAGMA table_info(workspace)")}
            if "name" not in columns:       # migrate databases created before team mode
                db.execute("ALTER TABLE workspace ADD COLUMN name TEXT")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password TEXT NOT NULL, created REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS members (
                    workspace TEXT NOT NULL REFERENCES workspace(token) ON DELETE CASCADE,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    role TEXT NOT NULL CHECK (role IN ('viewer', 'editor', 'owner')),
                    PRIMARY KEY (workspace, user_id));
                CREATE TABLE IF NOT EXISTS sessions (
                    digest TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    workspace TEXT, expires REAL NOT NULL);
            """)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.execute("PRAGMA foreign_keys = ON")
        return _Tx(db)

    # ------------------------------------------------------------ inventories (both modes)
    def current(self, token):
        """Local mode: the cookie's workspace, or a new one when the cookie is missing or unknown."""
        with self.connect() as db:
            if token:
                row = db.execute("SELECT revision FROM workspace WHERE token = ?", (token,)).fetchone()
                if row:
                    return token, row[0]
            token = uuid4().hex
            db.execute("INSERT INTO workspace (token, revision, recipe) VALUES (?, 'default', NULL)", (token,))
            return token, "default"

    def revision(self, workspace):
        with self.connect() as db:
            row = db.execute("SELECT revision FROM workspace WHERE token = ?", (workspace,)).fetchone()
        if row is None:
            raise Forbidden("This workspace no longer exists.")
        return row[0]

    def recipe(self, token, revision):
        with self.connect() as db:
            row = db.execute("SELECT recipe FROM workspace WHERE token = ? AND revision = ?",
                             (token, revision)).fetchone()
        if row is None:
            raise InventoryChanged
        return json.loads(row[0])

    def replace(self, token, previous, revision, recipe):
        with self.connect() as db:
            updated = db.execute("UPDATE workspace SET revision = ?, recipe = ? WHERE token = ? AND revision = ?",
                                 (revision, json.dumps(recipe), token, previous))
            if updated.rowcount != 1:
                raise InventoryChanged

    def check(self):
        with self.connect() as db:
            db.execute("SELECT revision FROM workspace LIMIT 1").fetchone()

    # ------------------------------------------------------------ users and sessions (team mode)
    def add_user(self, username, password):
        username = username.strip()
        if not username or len(username) > 64 or not username.replace("-", "").replace("_", "").replace(".", "").isalnum():
            raise ValueError("Usernames use 1-64 letters, digits, '.', '-' or '_'.")
        if len(password) < 10:
            raise ValueError("Passwords need at least 10 characters.")
        with self.connect() as db:
            try:
                return db.execute("INSERT INTO users (username, password, created) VALUES (?, ?, ?)",
                                  (username, hash_password(password), time.time())).lastrowid
            except sqlite3.IntegrityError:
                raise ValueError(f"User {username!r} already exists.") from None

    @staticmethod
    def _change_password(db, uid, password):
        if not isinstance(password, str) or len(password) < 10:
            raise ValueError("Passwords need at least 10 characters.")
        db.execute("UPDATE users SET password = ? WHERE id = ?", (hash_password(password), uid))
        db.execute("DELETE FROM sessions WHERE user_id = ?", (uid,))

    def set_password(self, username, password):
        with self.connect() as db:
            self._change_password(db, self._user_id(db, username), password)

    def reset_member_password(self, session, workspace, username, password):
        """Workspace owners can reset an account only within their authority across its memberships."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            actor = db.execute(
                "SELECT s.user_id FROM sessions s JOIN members m ON m.user_id=s.user_id AND m.workspace=s.workspace "
                "WHERE s.digest=? AND s.workspace=? AND s.expires>? AND m.role='owner'",
                (token_digest(session), workspace, time.time())).fetchone()
            if not actor:
                raise Forbidden("An active workspace owner session is required.")
            target = db.execute("SELECT u.id FROM users u JOIN members m ON m.user_id=u.id "
                                "WHERE m.workspace=? AND u.username=?", (workspace, username)).fetchone()
            if not target:
                raise Forbidden("The account must be a member of this workspace.")
            if target != actor:
                outside = db.execute(
                    "SELECT 1 FROM members target WHERE target.user_id=? AND NOT EXISTS "
                    "(SELECT 1 FROM members owner WHERE owner.workspace=target.workspace "
                    "AND owner.user_id=? AND owner.role='owner') LIMIT 1", (target[0], actor[0])).fetchone()
                if outside:
                    raise Forbidden("An administrator must reset this shared account.")
            self._change_password(db, target[0], password)

    def delete_user(self, username):
        with self.connect() as db:
            db.execute("DELETE FROM users WHERE id = ?", (self._user_id(db, username),))

    def users(self):
        with self.connect() as db:
            return [{"username": u, "created": datetime.fromtimestamp(c).isoformat(timespec="seconds"),
                     "workspaces": n} for u, c, n in db.execute(
                "SELECT username, created, (SELECT COUNT(*) FROM members m WHERE m.user_id = users.id) "
                "FROM users ORDER BY username")]

    @staticmethod
    def _user_id(db, username):
        row = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            raise ValueError(f"No user named {username!r}.")
        return row[0]

    def login(self, username, password):
        """Returns a new session token, or raises AuthError."""
        with self.connect() as db:
            row = db.execute("SELECT id, password FROM users WHERE username = ?", (username,)).fetchone()
            if row is None:
                check_password(password, _DUMMY)
                raise AuthError("Wrong username or password.")
            if not check_password(password, row[1]):
                raise AuthError("Wrong username or password.")
            ws = db.execute("SELECT workspace FROM members WHERE user_id = ? ORDER BY role = 'owner' DESC, rowid "
                            "LIMIT 1", (row[0],)).fetchone()
            token = secrets.token_urlsafe(32)
            db.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))
            db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?)",
                       (token_digest(token), row[0], ws[0] if ws else None, time.time() + SESSION_SECONDS))
            return token

    def logout(self, token):
        with self.connect() as db:
            db.execute("DELETE FROM sessions WHERE digest = ?", (token_digest(token or ""),))

    def session(self, token):
        """{user_id, username, workspace, role, workspace_name} for a live session, else AuthError."""
        if not token:
            raise AuthError("Sign in to continue.")
        with self.connect() as db:
            row = db.execute(
                "SELECT s.user_id, u.username, s.workspace, m.role, w.name FROM sessions s "
                "JOIN users u ON u.id = s.user_id "
                "LEFT JOIN members m ON m.workspace = s.workspace AND m.user_id = s.user_id "
                "LEFT JOIN workspace w ON w.token = s.workspace "
                "WHERE s.digest = ? AND s.expires > ?", (token_digest(token), time.time())).fetchone()
        if row is None:
            raise AuthError("Your session has expired. Sign in again.")
        uid, username, ws, role, name = row
        if role is None:          # removed from the workspace since signing in
            ws = name = None
        return {"user_id": uid, "username": username, "workspace": ws, "role": role, "workspace_name": name}

    # ------------------------------------------------------------ workspaces and membership (team mode)
    def create_workspace(self, name, owner_id):
        name = (name or "").strip()
        if not name or len(name) > 80:
            raise ValueError("Workspace names need 1-80 characters.")
        token = uuid4().hex
        with self.connect() as db:
            db.execute("INSERT INTO workspace (token, revision, recipe, name) VALUES (?, 'default', NULL, ?)",
                       (token, name))
            db.execute("INSERT INTO members VALUES (?, ?, 'owner')", (token, owner_id))
        return token

    def workspaces(self, user_id):
        with self.connect() as db:
            return [{"id": t, "name": n, "role": r} for t, n, r in db.execute(
                "SELECT w.token, w.name, m.role FROM members m JOIN workspace w ON w.token = m.workspace "
                "WHERE m.user_id = ? ORDER BY w.name", (user_id,))]

    def workspace_by_name(self, name):
        with self.connect() as db:
            rows = db.execute("SELECT token FROM workspace WHERE name = ?", (name,)).fetchall()
        if len(rows) != 1:
            raise ValueError(f"Expected one workspace named {name!r}, found {len(rows)}.")
        return rows[0][0]

    def select_workspace(self, token, user_id, workspace):
        with self.connect() as db:
            if not db.execute("SELECT 1 FROM members WHERE workspace = ? AND user_id = ?",
                              (workspace, user_id)).fetchone():
                raise Forbidden("You are not a member of that workspace.")
            db.execute("UPDATE sessions SET workspace = ? WHERE digest = ?", (workspace, token_digest(token)))

    def members(self, workspace):
        with self.connect() as db:
            return [{"username": u, "role": r} for u, r in db.execute(
                "SELECT u.username, m.role FROM members m JOIN users u ON u.id = m.user_id "
                "WHERE m.workspace = ? ORDER BY u.username", (workspace,))]

    def set_member(self, workspace, username, role):
        """Add, change or (role 'none') remove a member. A workspace always keeps at least one owner."""
        if role not in ROLES + ("none",):
            raise ValueError("role must be viewer, editor, owner or none.")
        with self.connect() as db:
            uid = self._user_id(db, username)
            if role == "none":
                db.execute("DELETE FROM members WHERE workspace = ? AND user_id = ?", (workspace, uid))
            else:
                db.execute("INSERT INTO members VALUES (?, ?, ?) ON CONFLICT (workspace, user_id) "
                           "DO UPDATE SET role = excluded.role", (workspace, uid, role))
            owners = db.execute("SELECT COUNT(*) FROM members WHERE workspace = ? AND role = 'owner'",
                                (workspace,)).fetchone()[0]
            if owners == 0:
                raise ValueError("A workspace needs at least one owner.")   # rolls the change back

    # ------------------------------------------------------------ backups
    def backup(self, directory, keep=14):
        """Consistent online copy via SQLite's backup API; keeps the newest `keep` copies. Returns the new path."""
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        target = directory / f"{self.path.stem}-{stamp}.sqlite3"
        tmp = target.with_suffix(".partial")
        with closing(sqlite3.connect(self.path, timeout=15)) as src, closing(sqlite3.connect(tmp)) as dst:
            src.backup(dst)
        os.replace(tmp, target)
        copies = sorted(directory.glob(f"{self.path.stem}-*.sqlite3"))
        for old in copies[:max(0, len(copies) - keep)]:
            old.unlink()
        return target


class _Tx:
    """`with store.connect() as db:` commits on success, rolls back on error and always closes."""

    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self.db

    def __exit__(self, exc_type, *_):
        try:
            if exc_type is None:
                self.db.commit()
            else:
                self.db.rollback()
        finally:
            self.db.close()
