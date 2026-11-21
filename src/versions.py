"""Version parsing and NVD CPE range matching for uploaded inventories.

NVD describes affected software as CPE entries: either one exact version (`cpe:...:nginx:1.18.0`) or a range
(`versionStartIncluding` / `versionStartExcluding` / `versionEndIncluding` / `versionEndExcluding` on a `*`
version). A version of `*` or `-` with no range bounds applies to every version of the product.

Comparison is token based: "1.1.1k" -> (1, 1, 1, "k"). Numbers compare numerically, trailing ".0" parts are
ignored ("1.18" == "1.18.0"), a letter suffix sorts after the bare number ("1.1.1k" > "1.1.1"), and pre-release
words (alpha, beta, rc, pre, dev) sort before the release ("2.0rc1" < "2.0"). This covers the products the planner supports;
it is not a full implementation of every vendor's versioning scheme.
"""
import re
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


class RangeIndex:
    """CVE ids affecting (product, version), from the cve_affected table built by src/build_real.py."""

    def __init__(self, affected):
        self.by_product = {p: list(g.itertuples(index=False)) for p, g in affected.groupby("product")}
        self.covered = set(affected["cve_id"])   # CVEs that have version data at all
        self.cache = {}

    def has(self, product):
        return product in self.by_product

    def affecting(self, product, version):
        key = (product, vkey(version))
        if key not in self.cache:
            self.cache[key] = frozenset(
                r.cve_id for r in self.by_product.get(product, ())
                if in_range(version, r.version, r.start_incl, r.start_excl, r.end_incl, r.end_excl))
        return self.cache[key]
