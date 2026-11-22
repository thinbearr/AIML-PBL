"""Team mode over HTTP and HTTPS: accounts, roles, shared workspaces, async jobs, backups."""
import json
import os
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, HTTPSHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = {"alice": "alice-password-1", "bob": "bob-password-12"}


def manage(db, *args, stdin=None):
    return subprocess.run([sys.executable, "manage.py", "--db", str(db), *args], cwd=ROOT, input=stdin,
                          capture_output=True, text=True, check=True).stdout


def start(db, *extra):
    proc = subprocess.Popen([sys.executable, "-u", "server.py", "0", "--no-browser", "--team", "--db", str(db),
                             "--workers", "1", *extra], cwd=ROOT, stdout=subprocess.PIPE, text=True,
                            env={**os.environ, "TRIAGE_DATASET": "synthetic"})
    for line in proc.stdout:
        if line.startswith("Demo running at "):
            return proc, line.split()[3]
    proc.wait(15)
    raise RuntimeError("server did not start")


def stop(proc):
    proc.terminate()
    proc.wait(15)
    proc.stdout.close()


class Client:
    def __init__(self, base, context=None):
        self.base, self.jar = base, CookieJar()
        handlers = [ProxyHandler({}), HTTPCookieProcessor(self.jar)]
        if context:
            handlers.append(HTTPSHandler(context=context))
        self.opener = build_opener(*handlers)

    def call(self, path, body=None):
        req = Request(self.base + path, data=None if body is None else json.dumps(body).encode(),
                      headers={"Content-Type": "application/json"})
        try:
            resp = self.opener.open(req, timeout=120)
        except HTTPError as exc:
            resp = exc
        with resp:
            return resp.status, json.load(resp), resp.headers

    def ok(self, path, body=None, status=200):
        code, data, _ = self.call(path, body)
        assert code == status, (path, code, data)
        return data


class TeamTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tmp = Path(tmp.name)
        cls.db = cls.tmp / "team.sqlite3"
        for user in ("alice", "bob"):
            manage(cls.db, "add-user", user, "--password-stdin", stdin=PASSWORD[user] + "\n")
        manage(cls.db, "create-workspace", "Ops", "--owner", "alice")
        manage(cls.db, "set-member", "Ops", "bob", "viewer")
        cls.proc, cls.base = start(cls.db)
        cls.addClassCleanup(stop, cls.proc)

    def login(self, user):
        c = Client(self.base)
        data = c.ok("/api/login", {"username": user, "password": PASSWORD[user]})
        self.assertEqual(data["workspaces"][0]["name"], "Ops")
        return c

    def test_owner_password_reset(self):
        path = "/api/workspaces/members/reset-password"
        username, original = "reset-fixture", "original-reset-value"
        manage(self.db, "add-user", username, "--password-stdin", stdin=original + "\n")
        self.addCleanup(manage, self.db, "delete-user", username)
        manage(self.db, "set-member", "Ops", username, "editor")
        body = {"username": username, "password": "temporary-reset-value"}
        alice, bob = self.login("alice"), self.login("bob")
        target = Client(self.base)
        target.ok("/api/login", {"username": username, "password": original})
        self.assertEqual(Client(self.base).call(path, body)[0], 401)
        self.assertEqual(bob.call(path, body)[0], 403)
        self.assertEqual(target.call(path, body)[0], 403)
        self.assertEqual(alice.call(path, dict(body, username="unrelated"))[0], 403)
        self.assertEqual(alice.call(path, dict(body, password="short"))[0], 400)
        alice.ok(path, body)
        self.assertEqual(target.call("/api/meta")[0], 401)
        self.assertEqual(target.call("/api/login", {"username": username, "password": original})[0], 401)
        target.ok("/api/login", body)
        manage(self.db, "create-workspace", "Private identity test", "--owner", username)
        self.assertEqual(alice.call(path, body)[0], 403)

    def test_roles_sharing_and_jobs(self):
        anon = Client(self.base)
        self.assertEqual(anon.ok("/api/session"), {"team": True, "user": None})
        self.assertEqual(anon.ok("/api/health")["mode"], "team")
        for path in ("/api/meta", "/api/model", "/api/plan"):
            code, data, _ = anon.call(path)
            self.assertEqual((code, data.get("login")), (401, True), path)

        alice, bob = self.login("alice"), self.login("bob")
        session_cookie = next(c for c in alice.jar if c.name == "triage_session")
        self.assertTrue(session_cookie.has_nonstandard_attr("HttpOnly"))
        fixture = (ROOT / "web/sample_inventory.csv").read_text()
        upload = alice.ok("/api/upload", {"name": "sample.csv", "csv": fixture})
        rev = upload["meta"]["inventory_id"]
        self.assertEqual(bob.ok("/api/meta")["inventory_id"], rev)          # same shared workspace
        self.assertEqual(bob.call("/api/upload", {"csv": fixture})[0], 403)  # viewers cannot replace it
        self.assertEqual(bob.call("/api/workspaces/members", {"username": "bob", "role": "owner"})[0], 403)

        # Asynchronous job: same result as the synchronous endpoint.
        job = bob.ok("/api/jobs", {"kind": "plan", "strategy": "ml_ilp", "pct": 20, "inventory_id": rev}, 202)
        for _ in range(240):
            status = bob.ok(f"/api/jobs?id={job['id']}")
            if status["status"] in ("done", "failed"):
                break
            time.sleep(0.25)
        self.assertEqual(status["status"], "done", status)
        sync = bob.ok(f"/api/plan?strategy=ml_ilp&pct=20&inventory_id={rev}")
        self.assertEqual(status["result"]["plan"], sync["plan"])
        self.assertEqual(alice.call(f"/api/jobs?id={job['id']}")[0], 200)  # same workspace
        self.assertEqual(bob.call("/api/jobs", {"kind": "plan", "pct": "nan"})[0], 400)
        self.assertEqual(bob.call("/api/jobs?id=missing")[0], 404)

        members = alice.ok("/api/workspaces/members", {"username": "bob", "role": "editor"})
        self.assertIn({"username": "bob", "role": "editor"}, members)
        self.assertEqual(bob.call("/api/inventory", {"hosts": 3, "seed": 2})[0], 200)
        self.assertEqual(alice.call("/api/workspaces/members", {"username": "alice", "role": "viewer"})[0], 400)

        # A workspace bob creates is private to him.
        bob.ok("/api/workspaces", {"name": "Bob lab"})
        self.assertNotEqual(bob.ok("/api/meta")["inventory_id"], alice.ok("/api/meta")["inventory_id"])

        bob.ok("/api/logout", {})
        self.assertEqual(bob.call("/api/meta")[0], 401)

    def test_login_throttle_and_backup(self):
        c = Client(self.base)
        for _ in range(5):
            self.assertEqual(c.call("/api/login", {"username": "mallory", "password": "x" * 12})[0], 401)
        code, _, headers = c.call("/api/login", {"username": "mallory", "password": "x" * 12})
        self.assertEqual((code, headers["Retry-After"]), (429, "300"))
        self.assertEqual(c.call("/api/login", {"username": "alice", "password": "wrong-password"})[0], 401)

        out = Path(manage(self.db, "backup", str(self.tmp / "backups"), "--keep", "2").strip())
        for _ in range(2):
            manage(self.db, "backup", str(self.tmp / "backups"), "--keep", "2")
        self.assertEqual(len(list((self.tmp / "backups").glob("*.sqlite3"))), 2)
        self.assertFalse(out.exists())        # the oldest copy was pruned
        newest = sorted((self.tmp / "backups").glob("*.sqlite3"))[-1]
        with sqlite3.connect(newest) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM users").fetchone()[0], 2)


class StartupTest(unittest.TestCase):
    def test_team_on_network_needs_tls(self):
        r = subprocess.run([sys.executable, "server.py", "0", "--no-browser", "--team", "--host", "0.0.0.0"],
                           cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--certfile", r.stderr)

    @unittest.skipUnless(shutil.which("openssl"), "openssl not on PATH")
    def test_https(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp, "cert.pem"), Path(tmp, "key.pem")
            config = Path(tmp, "openssl.cnf")
            config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
            subprocess.run(["openssl", "req", "-config", str(config), "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-keyout", str(key), "-out", str(cert), "-subj", "/CN=127.0.0.1",
                            "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
            db = Path(tmp, "tls.sqlite3")
            manage(db, "add-user", "alice", "--password-stdin", stdin=PASSWORD["alice"] + "\n")
            manage(db, "create-workspace", "Ops", "--owner", "alice")
            proc, base = start(db, "--certfile", str(cert), "--keyfile", str(key))
            try:
                self.assertTrue(base.startswith("https://"))
                c = Client(base, ssl.create_default_context(cafile=str(cert)))   # verifies the certificate
                code, data, headers = c.call("/api/login", {"username": "alice", "password": PASSWORD["alice"]})
                self.assertEqual(code, 200, data)
                self.assertIn("Secure", headers["Set-Cookie"])
                self.assertIn("max-age", headers["Strict-Transport-Security"])
                self.assertTrue(c.ok("/api/health")["tls"])
            finally:
                stop(proc)


if __name__ == "__main__":
    unittest.main()
