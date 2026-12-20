"""
CVSS 3.1 calculator tests.

REFERENCE_SCORES pairs a vector with its official base score. The CVE named
next to some of them is an example with that vector; check it yourself on
https://nvd.nist.gov/vuln/detail/<CVE-ID> and add more of your own.
"""

import pytest

from vulnsim.models import Package, Vulnerability
from vulnsim import module3_risk as m3

REFERENCE_SCORES = [
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),   # e.g. CVE-2020-14343 (PyYAML)
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),  # e.g. CVE-2021-44228 (Log4Shell)
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),   # e.g. CVE-2014-0160 (Heartbleed)
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),   # e.g. CVE-2023-44487 (HTTP/2 Rapid Reset)
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),   # e.g. CVE-2021-3156 (sudo)
    ("AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),   # e.g. CVE-2021-23337 (lodash)
    ("AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N", 5.6),   # e.g. CVE-2024-35195 (requests)
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # typical reflected XSS
    ("AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),   # typical stored XSS
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N", 5.3),
    ("AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", 5.3),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9),
    ("AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 4.6),
    ("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
]


@pytest.mark.parametrize("vector, expected", REFERENCE_SCORES)
def test_reference_scores(vector, expected):
    assert m3.base_score("CVSS:3.1/" + vector) == expected


def test_cvss_30_vectors_are_accepted():
    assert m3.base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8


def test_roundup_avoids_float_errors():
    assert m3.roundup(4.000000001) == 4.0
    assert m3.roundup(4.02) == 4.1
    assert m3.roundup(9.75) == 9.8


def test_working_is_shown_step_by_step():
    d = m3.base_score_details("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert round(d["iss"], 4) == 0.9148
    assert round(d["impact"], 4) == 5.8731
    assert round(d["exploitability"], 4) == 3.8870
    assert d["severity"] == "Critical"


@pytest.mark.parametrize("bad", [
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",      # A missing
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # bad value
    "CVSS:2.0/AV:N",                                  # wrong version
    "",
])
def test_bad_vectors_raise(bad):
    with pytest.raises(m3.CVSSError):
        m3.parse_vector(bad)


def test_severity_bands():
    assert [m3.severity_from_score(s) for s in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10)] == \
        ["None", "Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]


def test_fallbacks_for_v4_and_missing_vectors():
    v4 = Vulnerability(id="A", cvss_vector="CVSS:4.0/AV:N", cvss_version="4.0", advisory_severity="MODERATE")
    assert m3.assess(v4) == (None, "Medium", "advisory rating (CVSS 4.0 only)")
    assert m3.assess(Vulnerability(id="B"))[1] == "Unknown"


def test_findings_sorted_most_severe_first():
    pkg = Package("p", "1", "PyPI")
    results = {pkg.key: [
        Vulnerability(id="low", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", cvss_version="3.1"),
        Vulnerability(id="crit", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cvss_version="3.1"),
        Vulnerability(id="unknown"),
    ]}
    findings = m3.build_findings([pkg], results)
    assert [f.vulnerability.id for f in findings] == ["crit", "low", "unknown"]
