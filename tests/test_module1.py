from vulnsim.models import Package, Vulnerability, Finding
from vulnsim import module1_input as m1


def test_requirements_pinned_unpinned_and_skipped():
    text = """
# a comment
Jinja2==3.1.2
PyYAML===5.3.1
requests[socks] == 2.31.0 ; python_version >= "3.8"   # inline comment
flask>=2.0
numpy
django==4.*
-r other.txt
git+https://github.com/x/y.git
"""
    packages, problems = m1.parse_requirements(text)
    found = {p.name: p for p in packages}
    assert found["jinja2"].version == "3.1.2"
    assert found["pyyaml"].version == "5.3.1"           # name normalised, === accepted
    assert found["requests"].version == "2.31.0"        # extras and markers removed
    assert found["flask"].version is None and "not pinned" in found["flask"].note
    assert found["numpy"].version is None
    assert found["django"].version is None              # wildcard is not an exact pin
    assert len(problems) == 2                           # -r line and the git link


def test_requirements_line_continuation_and_hashes():
    text = "certifi==2024.2.2 \\\n    --hash=sha256:abc123\n"
    packages, problems = m1.parse_requirements(text)
    assert [(p.name, p.version) for p in packages] == [("certifi", "2024.2.2")]
    assert problems == []


def test_package_lock_v3_direct_and_indirect():
    with open("samples/package-lock.json", encoding="utf-8") as f:
        packages, problems = m1.parse_package_lock(f.read())
    found = {p.name: p for p in packages}
    assert set(found) == {"axios", "lodash", "follow-redirects"}
    assert found["lodash"].version == "4.17.20" and found["lodash"].direct
    assert not found["follow-redirects"].direct
    assert problems == []


def test_package_lock_v1_nested_tree():
    text = '{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", ' \
           '"dependencies": {"b": {"version": "2.0.0"}}}, "c": {"version": "file:../c"}}}'
    packages, _ = m1.parse_package_lock(text)
    found = {p.name: p for p in packages}
    assert found["a"].direct and not found["b"].direct
    assert found["c"].version is None                   # installed from a local link


def test_bad_json_is_reported():
    packages, problems = m1.parse_package_lock("{not json")
    assert packages == [] and "Not valid JSON" in problems[0]


def test_manual_rows():
    rows = [{"name": "Py_YAML", "version": "5.3.1", "ecosystem": "PyPI"},
            {"name": "lodash", "version": "", "ecosystem": "npm"},
            {"name": "x", "version": "1", "ecosystem": "Nope"},
            {"name": "", "version": "", "ecosystem": "PyPI"}]
    packages, problems = m1.parse_manual_rows(rows)
    assert [(p.name, p.version) for p in packages] == [("py-yaml", "5.3.1"), ("lodash", None)]
    assert len(problems) == 1


def test_summary_and_csv():
    pkg = Package("demo", "1.0", "PyPI")
    unchecked = Package("other", None, "PyPI")
    vuln = Vulnerability(id="CVE-2099-0001", summary='Says "hi", with a comma')
    findings = [Finding(pkg, vuln, 9.8, "Critical")]
    summary = m1.build_summary([pkg, unchecked], findings)
    assert summary["packages_checked"] == 1 and summary["packages_not_checked"] == 1
    assert summary["by_severity"]["Critical"] == 1
    csv_text = m1.findings_to_csv(findings)
    assert csv_text.splitlines()[0].startswith("Severity,Score,Package")
    assert '"Says ""hi"", with a comma"' in csv_text
