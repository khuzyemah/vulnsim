"""
MODULE 4: Patch Recommendation and Simulation

Recommendation (for PyPI and npm packages):
    1. Collect the "fixed" versions listed in every vulnerability of a package.
    2. Each vulnerability needs at least its own earliest fix, so the lowest
       version that could fix everything is the highest of those earliest fixes.
    3. Starting there, try the listed fixed versions in order and ask OSV again
       about each one (the "re-check loop"). The first version with no known
       vulnerabilities is recommended. We never just trust an advisory's number,
       because a later advisory can show that a fix was incomplete.
    4. If a candidate is still vulnerable, the flaws found in it list their own
       fixed versions, and those are added to the list of versions to try.

Simulation:
    The user picks new versions (the recommendations are filled in for them).
    We re-scan that changed list with Modules 2 and 3, without installing
    anything, and compare the results before and after.
"""

import re
from dataclasses import dataclass, field, replace
from typing import Optional

from packaging.version import InvalidVersion, Version

from .module2_detection import OSVError, detect, explain
from .module3_risk import SEVERITY_RANK, build_findings

RECOMMENDATION_ECOSYSTEMS = ("PyPI", "npm")
MAX_CHECKS = 6          # how many candidate versions we re-check per package at most


# ---------------------------------------------------------------------------
# Comparing version numbers
# ---------------------------------------------------------------------------

SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def _semver_key(text):
    """npm uses Semantic Versioning: 1.2.3, and 1.2.3-beta.1 comes BEFORE 1.2.3."""
    match = SEMVER.match(text)
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    if pre is None:
        pre_key = (1,)                                # a release beats any pre-release
    else:
        pre_key = (0,) + tuple((0, int(p), "") if p.isdigit() else (1, 0, p)
                               for p in pre.split("."))
    return (int(major), int(minor), int(patch), pre_key)


def _generic_key(text):
    """Fallback: compare number parts as numbers and word parts as text."""
    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p)
                 for p in re.split(r"[.\-_+]", text) if p)


def version_key(version, ecosystem):
    """A value that sorts versions correctly for the given ecosystem."""
    if ecosystem == "PyPI":
        try:
            return (0, Version(version))
        except InvalidVersion:
            pass
    if ecosystem == "npm":
        key = _semver_key(version)
        if key is not None:
            return (0, key)
    return (1, _generic_key(version))


def is_newer(a, b, ecosystem):
    """True if version a is newer than version b."""
    key_a, key_b = version_key(a, ecosystem), version_key(b, ecosystem)
    if key_a[0] != key_b[0]:                          # can't compare different formats
        return False
    return key_a > key_b


def is_prerelease(version, ecosystem):
    if ecosystem == "PyPI":
        try:
            return Version(version).is_prerelease
        except InvalidVersion:
            return False
    return "-" in version


# ---------------------------------------------------------------------------
# Recommendation
# ---------------------------------------------------------------------------

@dataclass
class Recommendation:
    package_name: str
    ecosystem: str
    current: str
    recommended: Optional[str] = None
    status: str = ""          # "safe", "partial", "no fix", "not supported", "error"
    message: str = ""
    checked: list = field(default_factory=list)   # [(version, vulnerabilities left), ...]
    no_fix_ids: list = field(default_factory=list)


def recommend(package, vulnerabilities, client, on_check=None):
    """
    Recommend a safe version for one package. See the steps at the top of this file.
    on_check - optional function called as on_check(version, vulnerabilities_left)
               after every re-check, so the app can show the loop live.
    """
    rec = Recommendation(package.name, package.ecosystem, package.version)
    eco = package.ecosystem

    if package.ecosystem not in RECOMMENDATION_ECOSYSTEMS:
        listed = sorted({v for vuln in vulnerabilities for v in vuln.fixed_versions})
        rec.status = "not supported"
        rec.message = ("Recommendations cover PyPI and npm only. Fixed versions listed: "
                       + (", ".join(listed) or "none"))
        return rec

    allow_pre = is_prerelease(package.version, eco)
    earliest_fixes = []
    all_fixes = set()
    for vuln in vulnerabilities:
        fixes = [v for v in vuln.fixed_versions
                 if is_newer(v, package.version, eco) and (allow_pre or not is_prerelease(v, eco))]
        if not fixes:
            rec.no_fix_ids.append(vuln.id)
            continue
        fixes.sort(key=lambda v: version_key(v, eco))
        earliest_fixes.append(fixes[0])
        all_fixes.update(fixes)

    if not earliest_fixes:
        rec.status = "no fix"
        rec.message = "None of these vulnerabilities has a fixed version listed yet."
        return rec

    lowest_possible = max(earliest_fixes, key=lambda v: version_key(v, eco))
    candidates = sorted((v for v in all_fixes
                         if not is_newer(lowest_possible, v, eco)),
                        key=lambda v: version_key(v, eco))

    tried = set()
    while candidates and len(rec.checked) < MAX_CHECKS:
        candidate = candidates.pop(0)
        if candidate in tried:
            continue
        tried.add(candidate)
        try:
            remaining = client.check_version(package.name, eco, candidate)
        except OSVError as error:
            rec.status = "error"
            rec.message = f"Could not re-check {candidate}: {error}"
            return rec
        rec.checked.append((candidate, len(remaining)))
        if on_check:
            on_check(candidate, len(remaining))
        if not remaining:
            rec.recommended = candidate
            break
        # Still vulnerable (for example an incomplete fix): the flaws found in this
        # candidate list their own fixed versions, so add those to the list to try.
        for vuln in remaining:
            for fixed in vuln.fixed_versions:
                if is_newer(fixed, candidate, eco) and fixed not in tried \
                        and (allow_pre or not is_prerelease(fixed, eco)):
                    candidates.append(fixed)
        candidates = sorted(set(candidates), key=lambda v: version_key(v, eco))

    if rec.recommended:
        rec.status = "safe" if not rec.no_fix_ids else "partial"
        rec.message = f"OSV lists no known vulnerabilities in {rec.recommended}."
        if rec.no_fix_ids:
            rec.message += f" (Still no fix for: {', '.join(rec.no_fix_ids)}.)"
    else:
        best = min(rec.checked, key=lambda pair: (pair[1], version_key(pair[0], eco)))
        rec.recommended = best[0]
        rec.status = "partial"
        rec.message = (f"No listed fix clears everything. {best[0]} leaves "
                       f"{best[1]} known vulnerabilit{'y' if best[1] == 1 else 'ies'}.")
    return rec


def recommend_all(findings, client, on_package=None, on_check=None):
    """
    One Recommendation per vulnerable package.
    on_package(package, number, total) and on_check(package, version, left) are
    optional hooks the app uses to show progress.
    """
    by_package = {}
    for finding in findings:
        by_package.setdefault(finding.package.key, (finding.package, []))[1].append(finding.vulnerability)
    recommendations = []
    for number, (package, vulns) in enumerate(by_package.values(), start=1):
        if on_package:
            on_package(package, number, len(by_package))
        check_hook = (lambda v, n, p=package: on_check(p, v, n)) if on_check else None
        recommendations.append(recommend(package, vulns, client, on_check=check_hook))
    return recommendations


# ---------------------------------------------------------------------------
# Simulation and before/after comparison
# ---------------------------------------------------------------------------

def simulate(packages, new_versions, client, progress=None):
    """
    Re-scan the project as if some packages were updated. Nothing is installed.
    new_versions: dict  package.key -> new version string
    progress: optional hook passed on to Module 2's detect() to show progress
    Returns (simulated_packages, findings_after, errors).
    """
    simulated = []
    for package in packages:
        new_version = (new_versions.get(package.key) or "").strip()
        if new_version and new_version != package.version:
            simulated.append(replace(package, version=new_version, note="simulated update"))
        else:
            simulated.append(package)
    results, errors = detect(simulated, client, progress=progress)
    findings_after = build_findings(simulated, results, explain)
    return simulated, findings_after, errors


def compare(packages_before, findings_before, packages_after, findings_after):
    """
    Compare two scans of the same project, package by package.
    Returns (rows, totals):
      rows   - one dict per package: versions, counts, and which IDs were fixed/added
      totals - vulnerability counts per severity, before and after
    """
    def ids_by_name(findings):
        table = {}
        for f in findings:
            table.setdefault((f.package.ecosystem, f.package.name), []).append(f.vulnerability)
        return table

    before, after = ids_by_name(findings_before), ids_by_name(findings_after)
    after_versions = {(p.ecosystem, p.name): p.version for p in packages_after}

    rows = []
    for package in packages_before:
        name_key = (package.ecosystem, package.name)
        old, new = before.get(name_key, []), after.get(name_key, [])
        new_ids = {i for v in new for i in v.all_ids}
        old_ids = {i for v in old for i in v.all_ids}
        fixed = [v.id for v in old if not set(v.all_ids) & new_ids]
        added = [v.id for v in new if not set(v.all_ids) & old_ids]
        new_version = after_versions.get(name_key, package.version)
        if not old and not new and new_version == package.version:
            continue                                   # clean before and after, nothing to show
        rows.append({
            "Package": package.name,
            "Before": package.version or "-",
            "After": new_version or "-",
            "Vulns before": len(old),
            "Vulns after": len(new),
            "Fixed": ", ".join(fixed),
            "New": ", ".join(added),
        })

    levels = sorted(SEVERITY_RANK, key=lambda s: -SEVERITY_RANK[s])
    totals = {"before": {s: 0 for s in levels}, "after": {s: 0 for s in levels}}
    for f in findings_before:
        totals["before"][f.severity] += 1
    for f in findings_after:
        totals["after"][f.severity] += 1
    return rows, totals
