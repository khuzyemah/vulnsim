"""
A tiny fake OSV server for the tests, so they run without internet.
The records below are made up for testing. They copy the SHAPE of real OSV
records (ids, aliases, severity, affected ranges) but not real data.
"""

from vulnsim.module4_patch import version_key

RECORDS = {
    # The same flaw listed three times, linked by aliases (like real CVE/GHSA/PYSEC records).
    "GHSA-aaaa-bbbb-cccc": {
        "id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2099-0001", "PYSEC-2099-1"],
        "summary": "Code injection in demo-lib templates",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-94"]},
        "affected": [{"package": {"name": "demo-lib", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM",
                                  "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
        "references": [{"type": "ADVISORY", "url": "https://example.com/ghsa"}],
    },
    "PYSEC-2099-1": {
        "id": "PYSEC-2099-1", "aliases": ["CVE-2099-0001", "GHSA-aaaa-bbbb-cccc"],
        "details": "demo-lib before 2.0.0 allows code injection.",
        "affected": [{"package": {"name": "demo-lib", "ecosystem": "PyPI"},
                      "ranges": [{"type": "GIT", "events": [{"fixed": "abc123"}]},
                                 {"type": "ECOSYSTEM",
                                  "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
    },
    # A second, different flaw in the same package, fixed later.
    "GHSA-dddd-eeee-ffff": {
        "id": "GHSA-dddd-eeee-ffff", "aliases": ["CVE-2099-0002"],
        "summary": "Denial of service in demo-lib parser",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-400"]},
        "affected": [{"package": {"name": "demo-lib", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM",
                                  "events": [{"introduced": "0"}, {"fixed": "2.1.0"}]}]}],
    },
    # npm: an incomplete fix. 4.1.0 claims to fix the first flaw, but a later
    # advisory shows 4.1.0 is still affected, fixed properly only in 4.1.1.
    "GHSA-npm1-0000-0001": {
        "id": "GHSA-npm1-0000-0001", "aliases": ["CVE-2099-1001"],
        "summary": "Prototype pollution in demo-js",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"}],
        "database_specific": {"severity": "MODERATE", "cwe_ids": ["CWE-1321"]},
        "affected": [{"package": {"name": "demo-js", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER",
                                  "events": [{"introduced": "0"}, {"fixed": "4.1.0"}]}]}],
    },
    "GHSA-npm1-0000-0002": {
        "id": "GHSA-npm1-0000-0002", "aliases": ["CVE-2099-1002"],
        "summary": "Incomplete fix for prototype pollution in demo-js",
        "severity": [{"type": "CVSS_V4",
                      "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N"}],
        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-1321"]},
        "affected": [{"package": {"name": "demo-js", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER",
                                  "events": [{"introduced": "4.1.0"}, {"fixed": "4.1.1"}]}]}],
    },
    # No fix exists yet.
    "GHSA-nofx-0000-0000": {
        "id": "GHSA-nofx-0000-0000", "summary": "Unfixed flaw in stuck-pkg",
        "database_specific": {"severity": "LOW"},
        "affected": [{"package": {"name": "stuck-pkg", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}],
    },
}


def _affects(record, name, ecosystem, version):
    for affected in record.get("affected", []):
        pkg = affected["package"]
        if pkg["name"] != name or pkg["ecosystem"] != ecosystem:
            continue
        for rng in affected.get("ranges", []):
            if rng["type"] == "GIT":
                continue
            introduced, fixed = None, None
            for event in rng["events"]:
                introduced = event.get("introduced", introduced)
                fixed = event.get("fixed", fixed)
            low_ok = introduced == "0" or version_key(version, ecosystem) >= version_key(introduced, ecosystem)
            high_ok = fixed is None or version_key(version, ecosystem) < version_key(fixed, ecosystem)
            if low_ok and high_ok:
                return True
    return False


class FakeOSV:
    """Use as OSVClient(transport=FakeOSV()). Counts calls so tests can check caching."""

    def __init__(self, down=False):
        self.calls = 0
        self.down = down

    def __call__(self, method, url, body):
        self.calls += 1
        if self.down:
            import requests
            raise requests.ConnectionError("network down")
        if url.endswith("/querybatch"):
            results = []
            for q in body["queries"]:
                ids = [rid for rid, rec in RECORDS.items()
                       if _affects(rec, q["package"]["name"], q["package"]["ecosystem"], q["version"])]
                results.append({"vulns": [{"id": i} for i in ids]} if ids else {})
            return {"results": results}
        if "/vulns/" in url:
            return RECORDS.get(url.rsplit("/", 1)[1], {})
        raise AssertionError(f"unexpected request {method} {url}")
