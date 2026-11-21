"""Version matching, scanner findings and operational columns, without starting a server."""
import sys
import unittest
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from common import load_config  # noqa: E402
from inventory_import import parse  # noqa: E402
from simulate import build_from_items  # noqa: E402
from versions import RangeIndex, compare, extract_version, in_range  # noqa: E402

KNOWN = {"nginx", "openssl", "ubuntu_linux", "wordpress", "windows_server", "nodejs", "iis"}


def cve(cid, product, ptype, split="test", p=0.5, label=0):
    return {"cve_id": cid, "product": product, "ptype": ptype, "split": split, "p_exploit": p, "label": label,
            "cvss": 7.5, "epss": 0.1, "c": "H", "i": "H", "a": "N"}


SCORED = pd.DataFrame([
    cve("CVE-2024-0001", "nginx", "server", label=1), cve("CVE-2024-0002", "nginx", "server"),
    cve("CVE-2021-0003", "nginx", "server", split="train"), cve("CVE-2024-0004", "openssl", "library"),
    cve("CVE-2024-0005", "ubuntu_linux", "os"), cve("CVE-2024-0006", "wordpress", "app"),
    cve("CVE-2024-0007", "windows_server", "os"), cve("CVE-2024-0008", "windows_server", "os"),
    cve("CVE-2024-0009", "linux_kernel", "os"),   # outside the 40 products: reachable through findings only
    cve("CVE-2024-0010", "openssl", "library"),   # also bundled in Node.js (see RANGES)
    cve("CVE-2024-0011", "nodejs", "server"),
])
OPEN = SCORED[(SCORED.split == "test") & SCORED["product"].isin(KNOWN)]
RANGES = RangeIndex(pd.DataFrame([
    # cve_id, product, version, start_incl, start_excl, end_incl, end_excl
    ("CVE-2024-0001", "nginx", "*", "1.0", "", "", "1.20.1"),
    ("CVE-2024-0002", "nginx", "*", "", "1.19", "1.25.3", ""),
    ("CVE-2021-0003", "nginx", "1.18.0", "", "", "", ""),
    ("CVE-2024-0004", "openssl", "*", "1.1.1", "", "", "1.1.1l"),
    ("CVE-2024-0007", "windows_server", "2019", "", "", "", ""),
    ("CVE-2024-0008", "windows_server", "2022", "", "", "", ""),
    ("CVE-2024-0010", "openssl", "*", "", "", "", ""),
    ("CVE-2024-0010", "nodejs", "*", "", "", "", ""),
    ("CVE-2024-0011", "nodejs", "*", "", "", "", ""),
    ("CVE-2024-0007", "iis", "*", "", "", "", ""),
], columns=["cve_id", "product", "version", "start_incl", "start_excl", "end_incl", "end_excl"]))


def items_by(items):
    return {(r.host, r.product): r for r in items.itertuples()}


class VersionTest(unittest.TestCase):
    def test_compare(self):
        for a, b, want in [("1.18", "1.18.0", 0), ("2.4.51", "2.4.6", 1), ("1.1.1k", "1.1.1", 1),
                           ("1.1.1k", "1.1.1l", -1), ("2.0rc1", "2.0", -1), ("10.0", "9.9.9", 1),
                           ("2012 r2", "2012_r2", 0), ("1.1.1a", "1.1.1", 1), ("2.0beta2", "2.0", -1)]:
            with self.subTest(a=a, b=b):
                self.assertEqual(compare(a, b), want)

    def test_ranges(self):
        self.assertTrue(in_range("1.18", "*", "1.0", "", "", "1.20.1"))
        self.assertFalse(in_range("1.20.1", "*", "1.0", "", "", "1.20.1"))
        self.assertFalse(in_range("1.19", "*", "", "1.19", "1.25.3", ""))
        self.assertTrue(in_range("1.25.3", "*", "", "1.19", "1.25.3", ""))
        self.assertTrue(in_range("anything", "-", "", "", "", ""))

    def test_extract(self):
        for raw, want in [("OpenSSL 1.1.1k", "1.1.1k"), ("Nginx 1.18", "1.18"), ("Ubuntu 20.04 LTS", "20.04"),
                          ("Windows Server 2012 R2", "2012 r2"), ("Google Chrome", None), ("node v16.3.0", "16.3.0")]:
            with self.subTest(raw=raw):
                self.assertEqual(extract_version(raw), want)


class ImportTest(unittest.TestCase):
    def test_versioned_findings_and_assumed_rows(self):
        text = ("host,software,version,cve,exposure,criticality\n"
                "web,nginx,1.18.0,,internet,4\n"          # versioned: 0001 (range), 0003 (exact, training period)
                "web,OpenSSL 1.1.1m,,,internet,4\n"       # version taken from the name; outside the range
                "web,WordPress,,,internet,4\n"            # no version: assumed, all open CVEs
                "db,,,\"CVE-2024-0009, CVE-2024-0005\",internal,5\n"   # findings, several ids in one cell
                "db,,,CVE-1999-9999,internal,5\n"         # unknown to the study dataset
                "win,Windows Server 2019,,,dmz,3\n")      # Windows edition matches only its own CVE
        items, report, cols, _ = parse(text, SCORED, OPEN, RANGES, KNOWN)
        got = items_by(items)
        self.assertEqual(set(got[("web", "nginx")].cve_ids), {"CVE-2024-0001", "CVE-2021-0003"})
        self.assertEqual(set(got[("web", "openssl")].cve_ids), {"CVE-2024-0010"})   # any-version entry
        self.assertEqual(set(got[("web", "wordpress")].cve_ids), {"CVE-2024-0006"})
        self.assertEqual(set(got[("db", "linux_kernel")].cve_ids), {"CVE-2024-0009"})
        self.assertEqual(set(got[("db", "ubuntu_linux")].cve_ids), {"CVE-2024-0005"})
        self.assertEqual(set(got[("win", "windows_server")].cve_ids), {"CVE-2024-0007"})
        m = report["matching"]
        self.assertEqual((m["versioned"], m["assumed"], m["findings"]), (3, 1, 2))
        self.assertEqual(m["unknown_cves"], [{"cve_id": "CVE-1999-9999", "rows": 1}])
        self.assertEqual(m["not_affected_total"], 0)
        self.assertTrue(any("assumed present" in n for n in report["notes"]))

    def test_windows_build_kb_and_missing_bounds(self):
        ranges = RangeIndex(pd.DataFrame([
            ("CVE-2024-0007", "windows_server", "*", "", "", "", "10.0.17763.5329", "2019"),
            ("CVE-2024-0008", "windows_server", "*", "", "", "", "", "2019"),
        ], columns=["cve_id", "product", "version", "start_incl", "start_excl", "end_incl", "end_excl", "edition"]))
        for level, expected in [("10.0.17763.5328", 2), ("10.0.17763.5329", 1), ("KB5034127", 1),
                                ("KB9999999", 2), ("", 2)]:
            with self.subTest(level=level):
                text = f"host,software,os_build\nwin,Windows Server 2019,{level}\nwin,IIS 10.0,\n"
                items, report, *_ = parse(text, SCORED, OPEN, ranges, KNOWN)
                got = items_by(items)
                self.assertEqual(len(got[("win", "windows_server")].cve_ids), expected)
                self.assertIn("CVE-2024-0008", got[("win", "windows_server")].cve_ids)
                self.assertEqual(report["matching"]["windows_build_fallback_total"], 1)
                self.assertEqual(report["matching"]["serviced_by_os_total"], 1)
                self.assertFalse(got[("win", "iis")].cve_ids)

    def test_shared_cves_counted_once_and_iis_serviced_by_windows(self):
        text = "host,software,version\napp,OpenSSL,3.0\napp,Node.js,20.1\napp,Windows Server 2019,\napp,IIS,10.0\n"
        items, report, *_ = parse(text, SCORED, OPEN, RANGES, KNOWN)
        got = items_by(items)
        self.assertEqual(set(got[("app", "openssl")].cve_ids), {"CVE-2024-0010"})   # attributed to openssl
        self.assertEqual(set(got[("app", "nodejs")].cve_ids), {"CVE-2024-0011"})
        self.assertEqual(set(got[("app", "iis")].cve_ids), set())
        self.assertEqual(report["matching"]["serviced_by_os"],
                         [{"host": "app", "product": "iis", "patched_by": "windows_server"}])
        self.assertEqual(report["matching"]["shared_cves"], 1)
        self.assertEqual(report["matching"]["not_affected_total"], 0)       # serviced, not "not affected"

    def test_risk_is_probability_of_any_exploit_not_a_sum(self):
        from simulate import patch_risk
        many = pd.DataFrame({"p_exploit": [0.01] * 1800, "epss": 0.0, "c": "H", "i": "H", "a": "N"})
        one = pd.DataFrame({"p_exploit": [0.9], "epss": 0.0, "c": "H", "i": "H", "a": "N"})
        per_cve, benefit, _ = patch_risk(many, 1, 1.0)
        self.assertGreater(per_cve.sum(), 10)        # the old sum would rank this first ...
        self.assertLess(benefit, 1.0)                # ... the probability of any exploit is bounded by 1
        self.assertGreater(patch_risk(one, 3, 1.0)[1], benefit)

    def test_synthetic_dataset_ignores_versions(self):
        items, report, *_ = parse("host,software\nweb,nginx 1.25.9\n", SCORED, OPEN, None, KNOWN)
        self.assertEqual(set(items.iloc[0].cve_ids), {"CVE-2024-0001", "CVE-2024-0002"})
        self.assertTrue(any("no version data" in n for n in report["notes"]))

    def test_operational_columns_drive_cost_and_dependencies(self):
        cfg = load_config()
        text = ("host,software,criticality,effort_hours,downtime_hours,requires\n"
                "web,Ubuntu 22.04,2,6,0.5,\n"
                "web,WordPress,2,1.5,,os\n"
                "web,nginx,2,,,ghost-product\n")
        items, report, *_ = parse(text, SCORED, OPEN, None, KNOWN)
        self.assertEqual(report["operational"], {"items": 3, "effort_given": 2, "downtime_given": 1,
                                                 "requires_given": 2})
        hosts, patches, links, dropped = build_from_items(SCORED, cfg, items, 0)
        p = patches.set_index("product")
        penalty = cfg["network"]["downtime_penalty"]
        self.assertAlmostEqual(p.loc["ubuntu_linux", "cost"], 6 + penalty * 0.5 * 2)
        default_dt = cfg["network"]["downtime_hours"]["app"]
        self.assertAlmostEqual(p.loc["wordpress", "cost"], 1.5 + penalty * default_dt * 2)
        self.assertEqual(p.loc["wordpress", "requires"], p.loc["ubuntu_linux", "patch_id"])
        self.assertEqual(p.loc["nginx", "requires"], -1)
        self.assertEqual(p.loc["nginx", "effort_source"], "estimate")
        self.assertEqual(dropped, [{"host": "web", "product": "nginx", "requires": "ghost-product"}])
        self.assertEqual(list(patches.patch_id), list(range(len(patches))))
        self.assertTrue(set(links.patch_id) == set(patches.patch_id))

    def test_rejects_bad_input(self):
        for text, msg in [("host,software,effort_hours\nweb,nginx,-3\n", "effort_hours"),
                          ("machine_type,cost\nx,1\n", "Missing a 'host' column"),
                          ("host,notes\nweb,x\n", "'product' or 'cve'"),
                          ("host,software\nweb,unheard-of-tool\n", "None of the rows")]:
            with self.subTest(msg=msg), self.assertRaisesRegex(ValueError, msg):
                parse(text, SCORED, OPEN, RANGES, KNOWN)


if __name__ == "__main__":
    unittest.main()
