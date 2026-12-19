"""Exercise the HTTP contract with independent cookie jars and a real server restart."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[1]


def browser():
    return build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))


class BackendTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.database = Path(directory.name) / "workspaces.sqlite3"
        cls.start_server()
        cls.addClassCleanup(cls.stop_server)

    @classmethod
    def start_server(cls):
        cls.process = subprocess.Popen(
            [sys.executable, "-u", "server.py", "0", "--no-browser"], cwd=ROOT,
            env={**os.environ, "TRIAGE_DB_PATH": str(cls.database)},
            stdout=subprocess.PIPE, text=True,
        )
        banner = cls.process.stdout.readline()
        if not banner.startswith("Demo running at "):
            cls.stop_server()
            raise RuntimeError("The test server failed to start.")
        cls.base = banner.split()[3]

    @classmethod
    def stop_server(cls):
        cls.process.terminate()
        cls.process.wait(timeout=15)
        cls.process.stdout.close()

    def request(self, client, path, body=None, status=200):
        data = json.dumps(body).encode() if body is not None else None
        req = Request(self.base + path, data=data, headers={"Content-Type": "application/json"})
        try:
            response = client.open(req, timeout=60)
        except HTTPError as exc:
            response = exc
        with response:
            result = json.load(response)
            self.assertEqual(response.status, status, result)
            return result

    def test_upload_plan_isolation_and_restart(self):
        alice, bob = browser(), browser()
        original = self.request(bob, "/api/meta")
        fixture = (ROOT / "web/sample_inventory.csv").read_text()
        upload = self.request(alice, "/api/upload", {"name": "sample.csv", "csv": fixture})
        revision = upload["meta"]["inventory_id"]
        self.assertGreater(upload["meta"]["dependencies"], 0)      # from the sample's requires column
        self.assertEqual(upload["report"]["operational"]["requires_given"], upload["meta"]["dependencies"])
        plan_path = f"/api/plan?strategy=ml_ilp&inventory_id={revision}"
        plan = self.request(alice, plan_path)
        self.assertTrue(plan["plan"])
        self.assertLessEqual(plan["cost_used"], plan["budget"] + 1e-6)
        selected = {p["patch_id"] for p in plan["plan"]}
        self.assertTrue(all(p["requires"] < 0 or p["requires"] in selected for p in plan["plan"]))
        self.assertEqual(plan["inventory_id"], revision)
        self.assertEqual(len(plan["hosts"]), upload["report"]["hosts"])
        self.assertEqual(self.request(bob, "/api/meta"), original)
        self.request(bob, plan_path, status=409)
        self.request(alice, "/api/upload", {"csv": "host,software\na,unrecognized"}, 400)
        self.request(alice, "/api/inventory", {"seed": 1, "inventory_id": original["inventory_id"]}, 409)
        self.assertEqual(self.request(alice, "/api/meta"), upload["meta"])

        job = self.request(alice, "/api/jobs", {"kind": "strategies", "pct": 20, "inventory_id": revision}, 202)
        for _ in range(240):
            finished = self.request(alice, f"/api/jobs?id={job['id']}")
            if finished["status"] != "queued" and finished["status"] != "running":
                break
            time.sleep(0.25)
        self.assertEqual(finished["status"], "done", finished)
        self.assertTrue(all(0 <= s["exposure_coverage_pct"] <= 100 for s in finished["result"]))

        self.stop_server()
        self.start_server()
        self.assertEqual(self.request(alice, f"/api/jobs?id={job['id']}"), finished)   # persisted across restart
        self.request(bob, f"/api/jobs?id={job['id']}", status=404)                    # other workspaces cannot see it
        self.assertEqual(self.request(alice, "/api/meta"), upload["meta"])
        self.assertEqual(self.request(alice, plan_path)["plan"], plan["plan"])
        patch = plan["plan"][0]
        self.assertEqual(self.request(alice, f"/api/patch?id={patch['patch_id']}")["patch"]["host"], patch["host"])
        self.assertEqual(self.request(alice, f"/api/host?host={patch['host']}")["host"], patch["host"])
        self.assertTrue(self.request(alice, f"/api/cve?id={patch['top_cve']}")["contrib"])
        self.assertEqual(self.request(alice, "/api/replay")["inventory_id"], revision)
        reset = self.request(alice, "/api/inventory", {"inventory_id": revision})
        self.assertEqual(reset["source"], "synthetic")
        self.assertEqual(self.request(bob, "/api/meta"), original)
        self.request(alice, plan_path, status=409)

    def test_concurrent_edits(self):
        client = browser()
        revision = self.request(client, "/api/meta")["inventory_id"]

        def edit(seed):
            req = Request(self.base + "/api/inventory",
                          data=json.dumps({"hosts": 3, "seed": seed, "inventory_id": revision}).encode(),
                          headers={"Content-Type": "application/json"})
            try:
                with client.open(req, timeout=30) as response:
                    return response.status
            except HTTPError as exc:
                with exc:
                    return exc.code

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sorted(pool.map(edit, [9, 10])), [200, 409])
        meta = self.request(client, "/api/meta")
        self.assertEqual(meta["hosts"], 3)
        self.stop_server()
        self.start_server()
        self.assertEqual(self.request(client, "/api/meta"), meta)

    def test_study_and_invalid_inputs(self):
        client = browser()
        for path in ("health", "data", "model", "whatif", "compare", "threshold", "cves"):
            with self.subTest(path=path):
                self.assertTrue(self.request(client, "/api/" + path))
        self.assertEqual(self.request(client, "/api/cves?q=%5B")["rows"], [])
        for path in ("plan?pct=nan", "plan?strategy=unknown", "pareto?gens=999999", "cves?sort=missing"):
            self.request(client, "/api/" + path, status=400)
        for path in ("host?host=missing", "patch?id=-1", "cve?id=missing", "unknown"):
            self.request(client, "/api/" + path, status=404)
        self.request(client, "/api/upload", status=405)
        self.request(client, "/api/upload", ["invalid"], 400)
        self.request(client, "/api/inventory", {"hosts": -1}, 400)

    def test_patch_detail_with_dependency(self):
        client = browser()
        plan = self.request(client, "/api/plan?strategy=ml_ilp&pct=100")["plan"]
        products = {p["patch_id"]: p["product"] for p in plan}
        dependent = [p for p in plan if p["requires"] >= 0 and p["requires"] in products]
        self.assertTrue(dependent, "the simulated inventory should contain patches with prerequisites")
        detail = self.request(client, f"/api/patch?id={dependent[0]['patch_id']}")
        self.assertEqual(detail["requires"], {"patch_id": dependent[0]["requires"], "product": products[dependent[0]["requires"]]})

    def test_zero_downtime_and_empty_selection(self):
        client = browser()
        self.request(client, "/api/upload", {"csv": "host,software\na,Chrome\nb,Firefox"})
        strategies = self.request(client, "/api/strategies?pct=100&dt=0")
        self.assertEqual([s["strategy"] for s in strategies],
                         ["random", "cvss_sorted", "epss_sorted", "epss_ilp", "ml_greedy", "ml_ilp", "ml_nsga2"])
        self.assertTrue(all(s["downtime_used"] == 0 for s in strategies))
        self.assertGreater(strategies[-1]["n_selected"], 0)
        empty = self.request(client, "/api/pareto?pct=0&pop=4&gens=2")
        self.assertIsNone(empty["gap_pct"])
        self.assertEqual(empty["selected"], 0)
