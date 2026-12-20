import pytest

from vulnsim.models import Package
from vulnsim import module2_detection as m2
from vulnsim import module3_risk as m3
from vulnsim import module4_patch as m4
from tests.fake_osv import FakeOSV


@pytest.fixture
def client(tmp_path):
    return m2.OSVClient(cache_dir=str(tmp_path), transport=FakeOSV(), retries=1)


def scan(packages, client):
    results, errors = m2.detect(packages, client)
    assert errors == []
    return m3.build_findings(packages, results, m2.explain)


def test_version_ordering():
    assert m4.is_newer("2.10.0", "2.9.0", "PyPI")         # numbers, not text: 10 > 9
    assert m4.is_newer("1.0.0", "1.0.0rc1", "PyPI")       # release after release candidate
    assert m4.is_newer("4.18.1", "4.18.0", "npm")
    assert m4.is_newer("1.0.0", "1.0.0-beta.2", "npm")
    assert m4.is_newer("1.0.0-beta.11", "1.0.0-beta.2", "npm")
    assert not m4.is_newer("1.0.0", "1.0.0", "npm")


def test_picks_lowest_version_that_fixes_everything(client):
    package = Package("demo-lib", "1.0.0", "PyPI")
    rec = m4.recommend_all(scan([package], client), client)[0]
    # Fixes are 2.0.0 and 2.1.0; 2.0.0 can't fix both, so the search starts at 2.1.0.
    assert rec.recommended == "2.1.0" and rec.status == "safe"
    assert rec.checked == [("2.1.0", 0)]


def test_recheck_catches_incomplete_fix(client):
    package = Package("demo-js", "4.0.0", "npm")
    rec = m4.recommend_all(scan([package], client), client)[0]
    # The advisory says 4.1.0 is fixed, but re-checking 4.1.0 finds a newer flaw.
    assert rec.checked[0] == ("4.1.0", 1)
    assert rec.recommended == "4.1.1" and rec.status == "safe"


def test_no_fix_available(client):
    package = Package("stuck-pkg", "1.0", "PyPI")
    rec = m4.recommend_all(scan([package], client), client)[0]
    assert rec.status == "no fix" and rec.recommended is None


def test_other_ecosystems_not_supported(client):
    vuln = m2.Vulnerability(id="X", fixed_versions=["1.2.3"])
    rec = m4.recommend(Package("g", "1.0.0", "Go"), [vuln], client)
    assert rec.status == "not supported" and "1.2.3" in rec.message


def test_simulation_before_and_after(client):
    packages = [Package("demo-lib", "1.0.0", "PyPI"), Package("demo-js", "4.0.0", "npm"),
                Package("clean-pkg", "1.0.0", "PyPI")]
    before = scan(packages, client)
    assert len(before) == 3

    new_versions = {packages[0].key: "2.1.0", packages[1].key: "4.1.0"}   # 4.1.0 = bad choice
    simulated, after, errors = m4.simulate(packages, new_versions, client)
    assert errors == []
    rows, totals = m4.compare(packages, before, simulated, after)

    by_name = {r["Package"]: r for r in rows}
    assert "clean-pkg" not in by_name                     # nothing to report
    assert by_name["demo-lib"]["Vulns after"] == 0
    assert by_name["demo-js"]["Fixed"] == "CVE-2099-1001"
    assert by_name["demo-js"]["New"] == "CVE-2099-1002"   # the update brought a new flaw
    assert sum(totals["before"].values()) == 3 and sum(totals["after"].values()) == 1
