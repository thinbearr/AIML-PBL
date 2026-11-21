"""Version parsing and NVD CPE range matching for uploaded inventories.

NVD describes affected software as CPE entries: either one exact version (`cpe:...:nginx:1.18.0`) or a range
(`versionStartIncluding` / `versionStartExcluding` / `versionEndIncluding` / `versionEndExcluding` on a `*`
version). A version of `*` or `-` with no range bounds applies to every version of the product.

Comparison is token based: "1.1.1k" -> (1, 1, 1, "k"). Numbers compare numerically, trailing ".0" parts are
ignored ("1.18" == "1.18.0"), a letter suffix sorts after the bare number ("1.1.1k" > "1.1.1"), and pre-release
words (alpha, beta, rc, pre, dev) sort before the release ("2.0rc1" < "2.0"). This covers the products the planner supports;
it is not a full implementation of every vendor's versioning scheme.
"""
import csv
import re
from collections import defaultdict
from pathlib import Path
from functools import lru_cache

PRE = {"alpha", "beta", "rc", "pre", "preview", "dev"}   # not "a"/"b": OpenSSL uses letters as patch levels
ANY = {"*", "-", ""}


@lru_cache(maxsize=65536)
def vkey(text):
    tokens = re.findall(r"\d+|[a-z]+", str(text).lower())
    return tuple((1, int(t)) if t.isdigit() else ((-1, t) if t in PRE else (0, t)) for t in tokens)


def compare(a, b):
    """-1, 0 or 1 for version strings a and b."""
    ka, kb = vkey(a), vkey(b)
    for i in range(max(len(ka), len(kb))):
        x = ka[i] if i < len(ka) else None
        y = kb[i] if i < len(kb) else None
        # A missing part counts as 0 against a number and as "no suffix" against a word.
        x = x or ((1, 0) if y[0] == 1 else (0, ""))
        y = y or ((1, 0) if x[0] == 1 else (0, ""))
        if x != y:
            return 1 if x > y else -1
    return 0


def in_range(version, exact, start_incl, start_excl, end_incl, end_excl):
    """True when `version` is affected by one NVD CPE entry."""
    if exact not in ANY:
        return compare(version, exact) == 0
    return ((not start_incl or compare(version, start_incl) >= 0)
            and (not start_excl or compare(version, start_excl) > 0)
            and (not end_incl or compare(version, end_incl) <= 0)
            and (not end_excl or compare(version, end_excl) < 0))


_VERSION = re.compile(r"(?<![a-z0-9])v?(\d+(?:[._]\d+)*[a-z]?\d*(?:[.\-]?(?:alpha|beta|rc|pre|dev)\d*)?)"
                      r"(?:[ _](r2|sp\d))?(?![a-z0-9])", re.I)


def extract_version(text):
    """The first version-like token of a software string: "OpenSSL 1.1.1k" -> "1.1.1k",
    "Windows Server 2012 R2" -> "2012 r2", "Chrome" -> None."""
    m = _VERSION.search(str(text))
    if not m:
        return None
    return (m.group(1) + (" " + m.group(2) if m.group(2) else "")).lower()


BUILD = re.compile(r"(?<![\d.])(?:10\.0\.)?(\d{5})\.(\d+)(?![\d.])")
KB = re.compile(r"\bKB\d{6,8}\b", re.I)
SERVER_LINES = {"14393": "2016", "17763": "2019", "20348": "2022", "26100": "2025"}


@lru_cache(maxsize=1)
def kb_builds():
    builds = defaultdict(set)
    with (Path(__file__).resolve().parents[1] / "data/windows_server_kb.csv").open() as source:
        for row in csv.DictReader(source):
            builds[row["kb"]].add(row["build"])
    return builds


def windows_level(software, version, level):
    """Resolve edition and build separately. Ambiguous KBs retain the edition-only fallback."""
    text = " ".join([software, version, level])
    edition = re.search(r"\b(2003|2008|2012|2016|2019|2022|2025)(?:[ _-]+(r2|23h2))?\b",
                        text.replace("_", " "), re.I)
    edition = " ".join(v.lower() for v in edition.groups() if v) if edition else ""
    kb, build = KB.search(text), BUILD.search(text)
    if build:
        build = f"10.0.{build[1]}.{build[2]}"
    elif kb:
        candidates = kb_builds().get(kb[0].upper(), set())
        if edition:
            candidates = {b for b in candidates if SERVER_LINES.get(b.split(".")[2]) == edition}
        build = next(iter(candidates)) if len(candidates) == 1 else None
    if build:
        family = SERVER_LINES.get(build.split(".")[2])
        if family and edition and family != edition:
            raise ValueError(f"OS build {build} conflicts with Windows Server {edition}.")
        edition = edition or family or ""
    return edition, build


class RangeIndex:
    """CVE ids affecting (product, version), from the cve_affected table built by src/build_real.py."""

    def __init__(self, affected):
        self.by_product = {p: list(g.itertuples(index=False)) for p, g in affected.groupby("product")}
        self.covered = set(affected["cve_id"])   # CVEs that have version data at all
        self.cache = {}

    def has(self, product):
        return product in self.by_product

    @lru_cache(maxsize=1024)
    def windows_affecting(self, edition, build):
        matched, unresolved = set(), set()
        for row in self.by_product.get("windows_server", ()):
            exact = row.version
            edition_value = getattr(row, "edition", "")
            row_edition = edition_value if isinstance(edition_value, str) else ""
            if not row_edition and exact not in ANY:
                m = BUILD.fullmatch(exact)
                row_edition = SERVER_LINES.get(m[1], "") if m else exact
            if edition and row_edition and vkey(edition) != vkey(row_edition):
                continue
            bounds = [row.start_incl, row.start_excl, row.end_incl, row.end_excl]
            exact_build = BUILD.fullmatch(exact)
            has_bounds = any(bounds) and all(not b or BUILD.fullmatch(b) for b in bounds)
            if build and (exact_build or has_bounds):
                def normalized(m):
                    return f"10.0.{m[1]}.{m[2]}"
                if in_range(build, normalized(exact_build) if exact_build else "*",
                            *(normalized(BUILD.fullmatch(b)) if b and has_bounds else "" for b in bounds)):
                    matched.add(row.cve_id)
            else:
                matched.add(row.cve_id)
                unresolved.add(row.cve_id)
        return frozenset(matched), frozenset(unresolved)

    def affecting(self, product, version):
        if product == "windows_server":
            edition, build = windows_level("", version, "")
            return self.windows_affecting(edition or ("" if build else version), build)[0]
        key = (product, vkey(version))
        if key not in self.cache:
            self.cache[key] = frozenset(
                r.cve_id for r in self.by_product.get(product, ())
                if in_range(version, r.version, r.start_incl, r.start_excl, r.end_incl, r.end_excl))
        return self.cache[key]
