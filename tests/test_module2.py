import pytest

from vulnsim.models import Package
from vulnsim import module2_detection as m2
from tests.fake_osv import FakeOSV


@pytest.fixture
def client(tmp_path):
    return m2.OSVClient(cache_dir=str(tmp_path), transport=FakeOSV(), retries=1)


def test_duplicates_are_merged_by_alias(client):
    package = Package("demo-lib", "1.0.0", "PyPI")
    results, errors = m2.detect([package], client)
    assert errors == []
    vulns = results[package.key]
    assert len(vulns) == 2                               # 3 records, but only 2 real flaws
    first = next(v for v in vulns if v.id == "CVE-2099-0001")
    assert set(first.aliases) == {"GHSA-aaaa-bbbb-cccc", "PYSEC-2099-1"}
    assert first.cvss_version == "3.1"
    assert first.cwe_ids == ["CWE-94"]
    assert first.fixed_versions == ["2.0.0"]             # the GIT commit hash is ignored
    assert first.summary == "Code injection in demo-lib templates"


def test_unpinned_packages_are_not_sent(client):
    results, errors = m2.detect([Package("demo-lib", None, "PyPI")], client)
    assert results == {} and errors == []
    assert client.transport.calls == 0


def test_cache_is_used_and_offline_mode_works(tmp_path):
    package = Package("demo-lib", "1.0.0", "PyPI")
    online = m2.OSVClient(cache_dir=str(tmp_path), transport=FakeOSV(), retries=1)
    m2.detect([package], online)

    offline = m2.OSVClient(cache_dir=str(tmp_path), offline=True,
                           transport=FakeOSV(down=True), retries=1)
    results, errors = m2.detect([package], offline)
    assert errors == [] and len(results[package.key]) == 2
    assert offline.transport.calls == 0                  # everything came from the cache

    results, errors = m2.detect([Package("demo-lib", "9.9.9", "PyPI")], offline)
    assert "Offline mode" in errors[0]


def test_network_down_gives_clear_error(tmp_path):
    client = m2.OSVClient(cache_dir=str(tmp_path), transport=FakeOSV(down=True), retries=2)
    m2.time.sleep = lambda s: None                       # don't really wait in tests
    results, errors = m2.detect([Package("demo-lib", "1.0.0", "PyPI")], client)
    assert results == {}
    assert "could not be reached after 2 tries" in errors[0]


def test_explanation_from_v31_vector(client):
    package = Package("demo-lib", "1.0.0", "PyPI")
    vuln = next(v for v in m2.detect([package], client)[0][package.key] if v.id == "CVE-2099-0001")
    text = m2.explain(vuln)
    assert "over the network" in text["how"]
    assert "no account or login" in text["how"]
    assert "run their own code" in text["impact"]
    assert "Code Injection" in text["weakness"]


def test_explanation_from_v4_vector_and_no_vector():
    v4 = m2.Vulnerability(id="X", cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N",
                          cvss_version="4.0", cwe_ids=["CWE-1321"])
    text = m2.explain(v4)
    assert "change any data" in text["impact"] and "Prototype Pollution" in text["weakness"]

    none = m2.explain(m2.Vulnerability(id="Y"))
    assert "no CVSS vector" in none["how"]


def test_explanation_describes_weakness_attack_and_consequence(client):
    package = Package("demo-lib", "1.0.0", "PyPI")
    vuln = next(v for v in m2.detect([package], client)[0][package.key] if v.id == "CVE-2099-0001")
    text = m2.explain(vuln)
    assert text["what"].startswith("Code Injection:")
    assert "executes" in text["attack"]
    assert "Run any code" in text["consequence"]


def test_unknown_weakness_falls_back_to_summary():
    vuln = m2.Vulnerability(id="Z", summary="Something odd in demo-lib", cwe_ids=["CWE-99999"])
    text = m2.explain(vuln)
    assert "Something odd in demo-lib" in text["what"]
    assert text["consequence"] == ""


def test_advisory_excerpt_is_cleaned_and_shortened():
    vuln = m2.Vulnerability(id="Z", details="### Impact\n\n" + "word " * 300 + "\n```code```")
    excerpt = m2.advisory_excerpt(vuln, limit=100)
    assert excerpt.startswith("Impact word") and excerpt.endswith("…") and len(excerpt) <= 102
