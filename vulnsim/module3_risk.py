"""
MODULE 3: Security Risk Assessment

Calculates the CVSS 3.1 base score of every vulnerability ourselves, from its
vector string, using the formulas in the FIRST CVSS v3.1 specification
(https://www.first.org/cvss/v3.1/specification-document, section 7).
Then it turns the score into a severity label and sorts the results.

Example vector:  CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  ->  9.8 Critical

    AV  Attack Vector         N network, A adjacent, L local, P physical
    AC  Attack Complexity     L low, H high
    PR  Privileges Required   N none, L low, H high
    UI  User Interaction      N none, R required
    S   Scope                 U unchanged, C changed
    C   Confidentiality       H high, L low, N none
    I   Integrity             H high, L low, N none
    A   Availability          H high, L low, N none

Records that only have a CVSS 4.0 vector (or none) can't be scored with these
formulas, so for those we use the severity label written in the advisory.
"""

import math

from .models import Finding

# Metric weights from the CVSS v3.1 specification (section 7.4).
WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges Required depends on Scope: if the scope changes, PR matters more.
PR_WEIGHTS = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
BASE_METRICS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]

SEVERITY_COLOURS = {
    "Critical": "#a855f7",
    "High": "#ef4444",
    "Medium": "#f97316",
    "Low": "#eab308",
    "None": "#64748b",
    "Unknown": "#475569",
}
SEVERITY_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "None": 1, "Unknown": 0}

# Words advisories use, mapped to our labels (GitHub says "MODERATE" for Medium).
ADVISORY_LABELS = {
    "CRITICAL": "Critical", "HIGH": "High", "MODERATE": "Medium", "MEDIUM": "Medium",
    "LOW": "Low", "NONE": "None",
}


class CVSSError(ValueError):
    """The vector string is not a valid CVSS 3.x base vector."""


def parse_vector(vector: str) -> dict:
    """
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' -> {'AV': 'N', 'AC': 'L', ...}
    Checks that all eight base metrics are there with allowed values.
    """
    if not vector or not vector.startswith(("CVSS:3.1/", "CVSS:3.0/")):
        raise CVSSError(f"Not a CVSS 3.x vector: {vector!r}")

    metrics = {}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            raise CVSSError(f"Bad part {part!r} in {vector!r}")
        name, value = part.split(":", 1)
        metrics[name] = value

    for name in BASE_METRICS:
        if name not in metrics:
            raise CVSSError(f"Missing metric {name} in {vector!r}")
    if metrics["S"] not in PR_WEIGHTS:
        raise CVSSError(f"Bad scope value {metrics['S']!r}")
    if metrics["PR"] not in PR_WEIGHTS["U"]:
        raise CVSSError(f"Bad PR value {metrics['PR']!r}")
    for name, allowed in WEIGHTS.items():
        if metrics[name] not in allowed:
            raise CVSSError(f"Bad {name} value {metrics[name]!r}")
    return metrics


def roundup(value: float) -> float:
    """
    Round UP to one decimal place, as defined in CVSS v3.1 Appendix A.
    Working with whole numbers avoids floating-point mistakes, e.g. a plain
    ceil(4.000000001 * 10) / 10 would wrongly give 4.1 instead of 4.0.
    """
    whole = round(value * 100000)
    if whole % 10000 == 0:
        return whole / 100000.0
    return (math.floor(whole / 10000) + 1) / 10.0


def base_score_details(vector: str) -> dict:
    """
    Calculate the CVSS 3.1 base score, step by step (spec section 7.1).
    Returns every intermediate value, so the app can show the working.
    """
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"

    av = WEIGHTS["AV"][m["AV"]]
    ac = WEIGHTS["AC"][m["AC"]]
    pr = PR_WEIGHTS[m["S"]][m["PR"]]
    ui = WEIGHTS["UI"][m["UI"]]
    c, i, a = WEIGHTS["C"][m["C"]], WEIGHTS["I"][m["I"]], WEIGHTS["A"][m["A"]]

    # Impact Sub-Score: how much damage to confidentiality, integrity, availability.
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    # Exploitability: how easy the attack is.
    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = roundup(min(1.08 * (impact + exploitability), 10))
    else:
        score = roundup(min(impact + exploitability, 10))

    return {
        "metrics": m,
        "weights": {"AV": av, "AC": ac, "PR": pr, "UI": ui, "C": c, "I": i, "A": a},
        "iss": iss,
        "impact": impact,
        "exploitability": exploitability,
        "score": score,
        "severity": severity_from_score(score),
    }


def base_score(vector: str) -> float:
    """Just the final CVSS 3.1 base score, e.g. 9.8."""
    return base_score_details(vector)["score"]


def severity_from_score(score: float) -> str:
    """Qualitative rating scale (spec section 5)."""
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def assess(vulnerability):
    """
    Work out (score, severity, source) for one vulnerability.
      * CVSS 3.x vector  -> we calculate the score
      * CVSS 4.0 only    -> label from the advisory (no 3.1 score)
      * no vector at all -> label from the advisory, or "Unknown"
    """
    if vulnerability.cvss_version in ("3.1", "3.0"):
        try:
            score = base_score(vulnerability.cvss_vector)
            return score, severity_from_score(score), f"calculated from CVSS {vulnerability.cvss_version}"
        except CVSSError:
            pass                                    # broken vector: fall back below

    label = ADVISORY_LABELS.get((vulnerability.advisory_severity or "").upper())
    if label:
        why = "CVSS 4.0 only" if vulnerability.cvss_version == "4.0" else "no CVSS 3.x vector"
        return None, label, f"advisory rating ({why})"
    return None, "Unknown", "no score or rating available"


def build_findings(packages, detection_results, explain_function=None):
    """
    Combine Module 1's packages and Module 2's vulnerabilities into Findings,
    score each one, and sort them: most severe first, then highest score.
    """
    by_key = {p.key: p for p in packages}
    findings = []
    for key, vulns in detection_results.items():
        package = by_key.get(key)
        if package is None:
            continue
        for vuln in vulns:
            score, severity, source = assess(vuln)
            findings.append(Finding(
                package=package, vulnerability=vuln, score=score,
                severity=severity, score_source=source,
                explanation=explain_function(vuln) if explain_function else {},
            ))
    return sort_findings(findings)


def sort_findings(findings):
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0),
                                           -(f.score or 0),
                                           f.package.name, f.vulnerability.id))
