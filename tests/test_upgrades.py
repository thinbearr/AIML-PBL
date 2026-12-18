"""Unit and HTTP integration tests for AIML-PBL upgrades:
- Day-0 receipt feature extraction (CVSS v4.0 / v2, reference domain flags)
- Distribution-shift Drift Guard + ReceiptFeaturizer
- CycloneDX / Trivy / Grype / SPDX SBOM ingestion & broad product matching
- Explicit upstream_host topology, service_group HA limits, mitigation weights
- Multi-hop attack-path propagation, host batch downtime, robust sigma budget,
  3-objective NSGA-II (and its risk/downtime trade-offs), and Wave 1/2/3 rollout scheduling
- HTTP contract for /api/health, /api/model, /api/sample_sbom, /api/upload, /api/plan, /api/waves
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import inventory_import  # noqa: E402
from drift import assess_drift, psi, reference_profile  # noqa: E402
from optimize import (Problem, build_ext, enforce_constraints, ext_risk, select_greedy, select_ilp,  # noqa: E402
                      select_multi_wave, select_nsga2)
from publication import predictors, receipt_features  # noqa: E402
from receipt_model import ReceiptFeaturizer  # noqa: E402
from simulate import build_from_items, load_config, mitigation_factor  # noqa: E402


class PublicationReceiptUpgradeTest(unittest.TestCase):
    def test_cvss_v4_v2_and_reference_tags(self):
        v4 = receipt_features(
            [
                ("description", "Remote code execution bug"),
                ("CVSS V4.0", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:N/SA:N"),
                ("reference", "https://github.com/org/repo/security/advisories/1"),
                ("reference", "https://www.exploit-db.com/exploits/99999"),
                ("CWE", "CWE-78"),
            ],
            median_cvss=7.0,
        )
        self.assertEqual(v4["cvss_ver"], 4)
        self.assertEqual(v4["av"], "N")
        self.assertEqual(v4["scope"], "C")
        self.assertGreaterEqual(v4["cvss"], 9.0)
        self.assertEqual(v4["ref_github"], 1)
        self.assertEqual(v4["ref_exploit_hint"], 1)
        self.assertEqual(v4["cwe"], 78)

        v2 = receipt_features(
            [
                ("description", "Kernel buffer overflow"),
                ("CVSS V2", "AV:N/AC:L/Au:S/C:C/I:P/A:N"),
                ("reference", "https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/x"),
                ("reference", "https://patchstack.com/database/vuln/example"),
            ],
            median_cvss=7.0,
        )
        self.assertEqual(v2["cvss_ver"], 2)
        self.assertEqual(v2["av"], "N")
        self.assertEqual(v2["pr"], "L")
        self.assertEqual(v2["c"], "H")
        self.assertEqual(v2["ref_kernel"], 1)
        self.assertEqual(v2["ref_wp_plugin"], 1)

    def test_predictors_handles_missing_base_columns(self):
        df = pd.DataFrame([{"cvss": 7.5, "pub_cvss": 9.8, "pub_cvss_ver": 4, "publication_features": True}])
        out = predictors(df)
        self.assertEqual(float(out.loc[0, "cvss"]), 9.8)
        self.assertEqual(int(out.loc[0, "cvss_ver"]), 4)


class DriftGuardAndFeaturizerTest(unittest.TestCase):
    def _sample_df(self, n=40, unknown=False):
        rng = np.random.default_rng(7)
        return pd.DataFrame({
            "vendor": ["unknown" if unknown else "nginx"] * n,
            "product": ["unknown" if unknown else "nginx"] * n,
            "av": ["unknown" if (unknown and i % 3 == 0) else "N" for i in range(n)],
            "ac": ["L"] * n, "pr": ["N"] * n, "ui": ["N"] * n,
            "scope": ["U"] * n, "c": ["H"] * n, "i": ["H"] * n, "a": ["H"] * n,
            "cwe": [0 if (unknown and i % 3 == 0) else 79 for i in range(n)],
            "n_refs": [2 if unknown else 6] * n,
            "cvss": rng.uniform(4.0, 9.8, n),
            "cvss_ver": [4 if unknown else 3] * n,
            "description": [f"remote overflow vector sample {i} module {i % 7}" for i in range(n)],
            "ref_github": [1 if i % 2 == 0 else 0 for i in range(n)],
        })

    def test_drift_triggers_on_day0_missingness(self):
        ref = reference_profile(self._sample_df(unknown=False))
        same = assess_drift(ref, self._sample_df(unknown=False))
        self.assertFalse(same["drift_detected"])
        self.assertEqual(same["recommended_route"], "legacy_model")

        shifted = assess_drift(ref, self._sample_df(unknown=True))
        self.assertTrue(shifted["drift_detected"])
        self.assertEqual(shifted["severity"], "high")
        self.assertEqual(shifted["recommended_route"], "receipt_model")
        self.assertGreaterEqual(shifted["metrics"]["vendor_unknown_rate"], 0.99)
        self.assertEqual(psi([0.5, 0.5], [0.5, 0.5]), 0.0)

    def test_drift_against_receipt_reference_only_fires_on_real_change(self):
        receipts = self._sample_df(n=60, unknown=True)
        ref = reference_profile(receipts)
        same = assess_drift(ref, receipts)
        self.assertFalse(same["drift_detected"], same["reasons"])   # missing vendor is normal for receipts
        worse = receipts.copy()
        worse.loc[: len(worse) * 2 // 3, "av"] = "unknown"           # CVSS vectors now missing for two thirds
        self.assertTrue(assess_drift(ref, worse)["drift_detected"])

    def test_imputed_cvss_does_not_count_towards_psi(self):
        observed = self._sample_df(n=60)
        ref = reference_profile(observed)
        imputed = pd.concat([observed, observed.assign(av="unknown", cvss=5.0)], ignore_index=True)
        self.assertLess(assess_drift(ref, imputed)["metrics"]["cvss_psi"], 0.01)

    def test_receipt_featurizer_fit_transform(self):
        df = self._sample_df(n=60, unknown=True)
        fz = ReceiptFeaturizer().fit(df, cvss_median=7.2)
        X = fz.transform(df.head(10))
        self.assertEqual(len(X), 10)
        self.assertIn("cvss_ver", X.columns)
        self.assertIn("ref_github", X.columns)
        self.assertTrue(any(c.startswith("svd_") for c in X.columns))


class SbomAndTopologyTest(unittest.TestCase):
    def _toy_scored(self):
        return pd.DataFrame([
            {"cve_id": "CVE-2024-10001", "product": "openssl", "vendor": "openssl", "ptype": "lib",
             "cvss": 9.8, "epss": 0.9, "p_exploit": 0.85, "label": 1.0, "description": "ssl",
             "published": pd.Timestamp("2024-02-01"), "split": "test", "kev_date": pd.NaT,
             "av": "N", "ac": "L", "pr": "N", "ui": "N", "scope": "U", "c": "H", "i": "H", "a": "H", "cwe": 119},
            {"cve_id": "CVE-2024-10002", "product": "redis", "vendor": "redis", "ptype": "app",
             "cvss": 8.1, "epss": 0.4, "p_exploit": 0.55, "label": 0.0, "description": "cache",
             "published": pd.Timestamp("2024-03-01"), "split": "test", "kev_date": pd.NaT,
             "av": "N", "ac": "L", "pr": "N", "ui": "N", "scope": "U", "c": "H", "i": "L", "a": "N", "cwe": 79},
            {"cve_id": "CVE-2024-10003", "product": "nginx", "vendor": "f5", "ptype": "app",
             "cvss": 7.5, "epss": 0.3, "p_exploit": 0.35, "label": 0.0, "description": "http",
             "published": pd.Timestamp("2024-04-01"), "split": "test", "kev_date": pd.NaT,
             "av": "N", "ac": "L", "pr": "N", "ui": "N", "scope": "U", "c": "L", "i": "L", "a": "L", "cwe": 20},
        ])

    def test_cyclonedx_trivy_grype_spdx_parsing(self):
        cdx = json.dumps({
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"name": "edge-gw"}},
            "components": [{"bom-ref": "c1", "name": "openssl", "version": "3.0.1"}],
            "vulnerabilities": [{"id": "CVE-2024-10001", "affects": [{"ref": "c1"}]}],
        })
        df_cdx, _ = inventory_import.read_table(cdx)
        self.assertEqual(df_cdx.loc[0, "host"], "edge-gw")
        self.assertIn("CVE-2024-10001", df_cdx.loc[0, "cve"])

        trivy = json.dumps({
            "ArtifactName": "img-prod",
            "Results": [{"Target": "api-01", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2024-10002", "PkgName": "redis", "InstalledVersion": "7.0"}
            ]}],
        })
        df_trivy, _ = inventory_import.read_table(trivy)
        self.assertEqual(df_trivy.loc[0, "host"], "api-01")
        self.assertEqual(df_trivy.loc[0, "product"], "redis")

        grype = json.dumps({
            "source": {"target": {"userInput": "worker-01"}},
            "matches": [{"vulnerability": {"id": "CVE-2024-10003"}, "artifact": {"name": "nginx", "version": "1.24"}}],
        })
        df_grype, _ = inventory_import.read_table(grype)
        self.assertEqual(df_grype.loc[0, "host"], "worker-01")

        spdx = json.dumps({"spdxVersion": "SPDX-2.3", "name": "billing-svc",
                           "packages": [{"name": "redis", "versionInfo": "7.0"}]})
        df_spdx, _ = inventory_import.read_table(spdx)
        self.assertEqual(df_spdx.loc[0, "host"], "billing-svc")
        self.assertEqual(df_spdx.loc[0, "product"], "redis")

    def test_explicit_topology_mitigation_and_broad_products(self):
        scored = self._toy_scored()
        # Broad product catalog includes 'redis' beyond legacy 40 products
        known = {"openssl", "redis", "nginx"}
        csv_text = (
            "host,product,exposure,criticality,upstream_host,service_group,mitigation\n"
            "edge-01,nginx,internet,5,,ingress,waf\n"
            "app-01,redis,dmz,4,edge-01,cache-ha,mfa\n"
            "db-01,openssl,internal,5,app-01,core,none\n"
        )
        items, rep, _, _ = inventory_import.parse(csv_text, scored, scored, None, known)
        self.assertEqual(rep["products"], 3)
        hosts, patches, _, _ = build_from_items(scored, load_config("real"), items, seed=0)
        self.assertEqual(hosts["topology_source"].iloc[0], "given")
        self.assertEqual(hosts["parent"].tolist(), [-1, 0, 1])
        self.assertLess(mitigation_factor("waf+mfa"), mitigation_factor("waf"))
        self.assertLess(mitigation_factor("waf"), 1.0)
        self.assertIn("ingress", set(patches["service_group"]))


class OptimizationUpgradeTest(unittest.TestCase):
    def test_multihop_batch_robust_ha_3obj_and_waves(self):
        hosts = pd.DataFrame({
            "host": ["edge-01", "app-01", "app-02", "db-01"],
            "exposure": ["internet", "dmz", "dmz", "internal"],
            "criticality": [5, 4, 4, 5],
            "parent": [-1, 0, 0, 1],
        })
        patches = pd.DataFrame({
            "patch_id": [0, 1, 2, 3, 4],
            "host": ["edge-01", "edge-01", "app-01", "app-02", "db-01"],
            "product": ["nginx", "openssl", "redis", "redis", "openssl"],
            "benefit": [10.0, 6.0, 7.0, 7.0, 9.0],
            "cost": [4.0, 3.0, 4.0, 4.0, 5.0],
            "downtime": [1.5, 1.0, 1.0, 1.0, 2.0],
            "requires": [-1, -1, -1, -1, -1],
            "service_group": ["ingress", "ingress", "web-ha", "web-ha", "db"],
        })
        ext = build_ext(patches, hosts, gamma=0.6)
        self.assertEqual([len(lvl) for lvl in ext["levels"]], [2, 1])  # depth 1 (app-01, app-02), depth 2 (db-01)
        base = ext_risk(np.zeros((1, 5)), ext)[0]
        patch_edge = ext_risk(np.array([[1, 0, 0, 0, 0]]), ext)[0]
        # Patching edge-01 cuts risk by > 10.0 direct benefit due to multi-hop propagation
        self.assertGreater(base - patch_edge, 10.0)

        pb_raw = Problem(patches, budget=12.0, downtime_limit=5.0, batch_downtime=False, robust_sigma=0.0, ha_groups=False)
        pb_adv = Problem(patches, budget=12.0, downtime_limit=5.0, batch_downtime=True, robust_sigma=0.25, ha_groups=True)
        # Same host reboot consolidation on edge-01 (patches 0 + 1: 1.5 + 0.15*1.0 = 1.65 < 2.5)
        ec_raw, dt_raw, ha_raw = pb_raw.eval_constraints(np.array([[1, 1, 0, 0, 0]]))
        ec_adv, dt_adv, ha_adv = pb_adv.eval_constraints(np.array([[1, 1, 0, 0, 0]]))
        self.assertAlmostEqual(dt_raw[0], 2.5)
        self.assertLess(dt_adv[0], dt_raw[0])
        self.assertGreater(ec_adv[0], ec_raw[0])  # chance-constrained sigma surcharge
        self.assertEqual(ha_raw[0], 0.0)

        # Taking both HA peers (app-01 + app-02) violates HA concurrency limit (2 > 2//2 = 1)
        self.assertFalse(pb_adv.feasible([False, False, True, True, False]))
        self.assertTrue(pb_adv.feasible([False, False, True, False, False]))

        pb_adv.set_ext(ext)
        X, ben, cost, dt = select_nsga2(pb_adv, pop=24, gens=12, seed=42, objectives=3, return_dt=True)
        self.assertGreater(len(X), 0)
        self.assertTrue(all(pb_adv.feasible(row) for row in X))
        self.assertEqual(len(dt), len(X))

        waves = select_multi_wave(patches, wave_fracs=(0.25, 0.35, 0.40), dt_frac=0.6, deps=True,
                                  batch_downtime=True, robust_sigma=0.1, ha_groups=True, ext=ext, seed=1)
        self.assertEqual(len(waves), 3)
        covered = np.zeros(len(patches), dtype=int)
        for w in waves:
            covered += w["mask"].astype(int)
        self.assertTrue(np.all(covered <= 1))  # disjoint rollout waves

    def test_planner_constants_default_to_the_original_values(self):
        hosts = pd.DataFrame({"host": ["gw", "app", "db"], "exposure": ["internet", "dmz", "internal"],
                              "criticality": [5, 4, 5], "parent": [-1, 0, 1]})
        patches = pd.DataFrame({"patch_id": range(5), "host": ["gw", "gw", "app", "db", "db"],
                                "benefit": [5.0, 3.0, 4.0, 6.0, 2.0], "cost": [2.0] * 5,
                                "downtime": [2.0, 1.0, 1.0, 3.0, 1.0], "requires": [-1] * 5,
                                "service_group": ["edge", "edge", "", "", ""]})
        X = np.array([[1, 1, 1, 1, 1], [1, 0, 1, 1, 0]], float)
        # Batching: the longest patch on a host counts fully, the rest at batch_rest (default 0.15)
        _, dt, _ = Problem(patches, 10, 10, batch_downtime=True).eval_constraints(X)
        self.assertAlmostEqual(dt[0], 2 + 0.15 * 1 + 1 + 3 + 0.15 * 1)
        _, dt_full, _ = Problem(patches, 10, 10, batch_downtime=True, batch_rest=1.0).eval_constraints(X)
        self.assertAlmostEqual(dt_full[0], X[0] @ patches["downtime"])
        # HA limit: max(1, int(size * ha_share)) equals the original max(1, size // 2) at the default
        groups = pd.DataFrame({"host": [f"h{i}" for i in range(9)], "service_group": ["g4"] * 4 + ["g5"] * 5})
        groups = groups.assign(patch_id=range(9), benefit=1.0, cost=1.0, downtime=1.0, requires=-1)
        limits = {g: lim for g, _, lim in Problem(groups, 9, 9, ha_groups=True).ha_constraints}
        self.assertEqual(limits, {"g4": 4 // 2, "g5": 5 // 2})
        self.assertEqual({g: lim for g, _, lim in Problem(groups, 9, 9, ha_groups=True, ha_share=0.0).ha_constraints},
                         {"g4": 1, "g5": 1})
        # Attack-path hop attenuation: default 0.5; hop 0 drops the influence of hosts two levels up
        ext = build_ext(patches, hosts, gamma=1.0)
        self.assertEqual(ext["hop"], 0.5)
        only_gw = np.array([[1, 1, 0, 0, 0]])
        self.assertTrue(np.allclose(ext_risk(only_gw, ext), ext_risk(only_gw, {**ext, "hop": 0.5})))
        self.assertGreater(ext_risk(np.zeros((1, 5)), ext)[0], ext_risk(np.zeros((1, 5)), {**ext, "hop": 0.0})[0])
        # Mitigation strength scales each control's reduction; 1.0 keeps the published weights
        self.assertAlmostEqual(mitigation_factor("waf"), 0.50)
        self.assertAlmostEqual(mitigation_factor("waf", 0.5), 0.75)
        self.assertAlmostEqual(mitigation_factor("waf+segmented", 1.5), 0.25)  # floor

    def test_fast_fill_matches_full_check_and_ilp_is_kept_feasible(self):
        rng = np.random.default_rng(7)
        n, n_hosts = 120, 30
        host = rng.integers(0, n_hosts, n)
        patches = pd.DataFrame({
            "host": [f"h{h:02d}" for h in host],
            "benefit": rng.gamma(2.0, 1.0, n), "cost": rng.uniform(1, 8, n), "downtime": rng.choice([0.0, 0.5, 1.0, 2.0], n),
            "requires": np.where(rng.random(n) < 0.15, rng.integers(0, n, n), -1),
            "service_group": [f"g{h // 3}" for h in host],
        })
        patches.loc[patches.requires == np.arange(n), "requires"] = -1
        for flags in ({"batch_downtime": True}, {"robust_sigma": 0.3}, {"ha_groups": True},
                      {"batch_downtime": True, "robust_sigma": 0.3, "ha_groups": True}):
            pb = Problem(patches, 0.3 * patches.cost.sum(), 0.3 * patches.downtime.sum(), **flags)
            order = np.argsort(-(pb.benefit / pb.cost), kind="stable")
            reference = np.zeros(n, bool)   # one full feasibility check per candidate
            for i in order:
                if reference[i]:
                    continue
                r = pb.req[i]
                trial = reference.copy()
                trial[[i] if (r < 0 or reference[r]) else [r, i]] = True
                if pb.feasible(trial):
                    reference = trial
            np.testing.assert_array_equal(select_greedy(pb), reference)
            self.assertTrue(pb.feasible(enforce_constraints(pb, select_ilp(pb))), flags)


class ServerUpgradeHTTPTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.database = Path(directory.name) / "upgrades.sqlite3"
        cls.process = subprocess.Popen(
            [sys.executable, "-u", "server.py", "0", "--no-browser"],
            cwd=ROOT,
            env={**os.environ, "TRIAGE_DB_PATH": str(cls.database)},
            stdout=subprocess.PIPE,
            text=True,
        )
        banner = cls.process.stdout.readline()
        if not banner.startswith("Demo running at "):
            cls.process.terminate()
            cls.process.wait(timeout=15)
            raise RuntimeError("Failed to start server for ServerUpgradeHTTPTest.")
        cls.base = banner.split()[3]
        cls.addClassCleanup(cls._stop)

    @classmethod
    def _stop(cls):
        cls.process.terminate()
        cls.process.wait(timeout=15)
        cls.process.stdout.close()

    def _request(self, client, path, body=None, status=200):
        data = json.dumps(body).encode() if body is not None else None
        req = Request(self.base + path, data=data, headers={"Content-Type": "application/json"})
        try:
            resp = client.open(req, timeout=60)
        except HTTPError as exc:
            resp = exc
        with resp:
            payload = json.load(resp)
            self.assertEqual(resp.status, status, payload)
            return payload

    def test_drift_sbom_waves_and_optimizer_flags(self):
        client = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        health = self._request(client, "/api/health")
        self.assertIn("drift", health)
        self.assertIn("receipt_drift", health)
        model_info = self._request(client, "/api/model")
        self.assertIn("drift", model_info)
        self.assertIn("receipt_drift", model_info)
        if health["dataset"] == "real":
            self.assertIsInstance(health["drift"], dict)
            self.assertTrue(health["drift"]["drift_detected"])
            self.assertEqual(health["drift"]["recommended_route"], "receipt_model")

        sbom = self._request(client, "/api/sample_sbom")
        doc = json.loads(sbom["json"])
        self.assertIn("Results", doc)

        up_sbom = self._request(client, "/api/upload", {"name": sbom["name"], "csv": sbom["json"]})
        rev = up_sbom["meta"]["inventory_id"]
        self.assertGreater(up_sbom["meta"]["patches"], 0)

        plan = self._request(
            client,
            f"/api/plan?strategy=ml_nsga2&pct=35&ext=1&batch_dt=1&robust_sigma=0.1&ha_groups=1&obj3=1&inventory_id={rev}",
        )
        self.assertTrue(plan["batch_dt"])
        self.assertTrue(plan["ha_groups"])
        self.assertTrue(plan["obj3"])
        self.assertAlmostEqual(plan["robust_sigma"], 0.1)
        # 3-objective mode returns the in-budget risk/downtime trade-offs; the plan shown is the most-risk one
        offs = plan["tradeoffs"]
        self.assertGreaterEqual(len(offs), 1)
        self.assertEqual([o["shown"] for o in offs].count(True), 1)
        self.assertTrue(offs[0]["shown"])
        self.assertAlmostEqual(offs[0]["ext_removed_pct"], plan["ext_removed_pct"])
        self.assertAlmostEqual(offs[0]["downtime_used"], plan["downtime_used"])
        for a, b in zip(offs, offs[1:]):  # less attack-path risk removed must buy strictly less downtime
            self.assertGreaterEqual(a["ext_removed_pct"], b["ext_removed_pct"])
            self.assertGreater(a["downtime_used"], b["downtime_used"])
        self.assertTrue(all(o["cost_used"] <= plan["budget"] + 1e-6 for o in offs))
        self.assertEqual(self._request(client, f"/api/plan?strategy=ml_ilp&pct=35&obj3=1&inventory_id={rev}")["tradeoffs"], [])

        waves_res = self._request(client, f"/api/waves?ext=1&batch_dt=1&ha_groups=1&inventory_id={rev}")
        self.assertEqual(len(waves_res["waves"]), 3)
        self.assertEqual(waves_res["inventory_id"], rev)

        # Custom CSV with explicit upstream_host topology + service_group + mitigation
        csv_topo = (
            "host,product,exposure,criticality,upstream_host,service_group,mitigation\n"
            "edge-01,nginx,internet,5,,ingress,waf\n"
            "app-01,openssl,dmz,4,edge-01,api-ha,none\n"
            "app-02,openssl,dmz,4,edge-01,api-ha,none\n"
        )
        up_csv = self._request(client, "/api/upload", {"name": "topo.csv", "csv": csv_topo})
        self.assertEqual(up_csv["meta"]["topology_source"], "given")


if __name__ == "__main__":
    unittest.main()
