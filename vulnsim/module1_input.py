"""
MODULE 1: Software Dependency Identification (and the final report)

Part A - Input: reads the user's packages from
    * a requirements.txt file (Python, PyPI)
    * a package-lock.json file (JavaScript, npm), including indirect dependencies
    * a list typed in by hand, for any ecosystem OSV covers
and turns every dependency into a Package object.

Part B - Report: builds the summary counts and the CSV export at the end.
"""

import csv
import io
import json
import re

from .models import Package, SUPPORTED_ECOSYSTEMS


# ---------------------------------------------------------------------------
# Part A: reading the input
# ---------------------------------------------------------------------------

# A requirement line looks like:   name[extra1,extra2] ==1.2.3 ; python_version<"3.8"
REQUIREMENT_PATTERN = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"   # the package name
    r"\s*(?P<extras>\[[^\]]*\])?"              # optional extras, e.g. [socks]
    r"\s*(?P<spec>.*)$"                        # the version part, e.g. ==2.31.0
)

# Only an exact pin (== or ===) tells us which version is installed.
# "==1.2.*" is a wildcard, so it does not count as pinned.
EXACT_PIN_PATTERN = re.compile(r"^===?\s*(?P<version>[^\s,;*]+)$")


def normalise_pypi_name(name: str) -> str:
    """PyPI treats 'PyYAML', 'pyyaml' and 'py_yaml' as the same name (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _logical_lines(text: str):
    """Yield (line_number, line) pairs, joining lines that end with a backslash."""
    buffer, start = "", None
    for number, raw in enumerate(text.splitlines(), start=1):
        if start is None:
            start = number
        if raw.rstrip().endswith("\\"):
            buffer += raw.rstrip()[:-1] + " "
            continue
        yield start, buffer + raw
        buffer, start = "", None
    if buffer:
        yield start, buffer


def parse_requirements(text: str, source: str = "requirements.txt"):
    """
    Read a requirements.txt file.

    Returns (packages, problems):
        packages - list of Package (unpinned ones have version=None and a note)
        problems - list of strings describing lines we skipped
    """
    packages, problems = [], []

    for number, line in _logical_lines(text):
        # Remove comments: a whole-line comment, or " # comment" at the end.
        line = re.split(r"(^|\s)#", line, maxsplit=1)[0].strip()
        if not line:
            continue

        # Options such as -r other.txt, -e ., --index-url ... are not packages.
        if line.startswith("-"):
            problems.append(f"Line {number}: skipped option '{line}'")
            continue

        # Links and local paths are not packages on PyPI.
        if "://" in line or line.startswith((".", "/")) or " @ " in line:
            problems.append(f"Line {number}: skipped link or path '{line}'")
            continue

        # Drop hashes (--hash=sha256:...) and environment markers (; python_version...).
        line = re.sub(r"\s--hash[=\s]\S+", "", line)
        line = line.split(";", 1)[0].strip()

        match = REQUIREMENT_PATTERN.match(line)
        if not match:
            problems.append(f"Line {number}: could not read '{line}'")
            continue

        name = normalise_pypi_name(match.group("name"))
        spec = match.group("spec").strip()
        pin = EXACT_PIN_PATTERN.match(spec)

        if pin:
            packages.append(Package(name, pin.group("version"), "PyPI", source))
        elif not spec:
            packages.append(Package(name, None, "PyPI", source,
                                    note="no version given, can't check"))
        else:
            packages.append(Package(name, None, "PyPI", source,
                                    note=f"not pinned ({spec}), can't check"))

    return _remove_duplicates(packages), problems


def parse_package_lock(text: str, source: str = "package-lock.json"):
    """
    Read an npm package-lock.json file.

    Newer files (lockfileVersion 2 and 3) list every installed package under
    "packages", with keys like "node_modules/lodash". The root project itself
    is the key "" and is skipped. Older files (lockfileVersion 1) use a nested
    "dependencies" tree instead, so both formats are handled.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        return [], [f"Not valid JSON: {error}"]

    packages, problems = [], []

    if isinstance(data.get("packages"), dict):
        entries = data["packages"]
        root = entries.get("", {})
        direct_names = set()
        for group in ("dependencies", "devDependencies",
                      "optionalDependencies", "peerDependencies"):
            direct_names.update(root.get(group, {}).keys())

        for key, info in entries.items():
            if key == "" or not isinstance(info, dict):
                continue                        # the project itself
            if info.get("link"):
                continue                        # a local link, not a real install
            name = info.get("name") or key.split("node_modules/")[-1]
            version = info.get("version")
            top_level = key.count("node_modules/") == 1
            direct = top_level and (name in direct_names or not direct_names)
            packages.append(_npm_package(name, version, source, direct, problems))

    elif isinstance(data.get("dependencies"), dict):
        # lockfileVersion 1: walk the nested tree
        def walk(tree, depth):
            for name, info in tree.items():
                if not isinstance(info, dict):
                    continue
                packages.append(_npm_package(name, info.get("version"), source,
                                             depth == 0, problems))
                walk(info.get("dependencies", {}), depth + 1)
        walk(data["dependencies"], 0)

    else:
        problems.append("No 'packages' or 'dependencies' section found")

    return _remove_duplicates([p for p in packages if p]), problems


def _npm_package(name, version, source, direct, problems):
    """Make a Package for npm, flagging versions that are links instead of numbers."""
    if not version:
        problems.append(f"{name}: no version listed")
        return Package(name, None, "npm", source, direct, note="no version listed")
    if ":" in version or "/" in version:        # e.g. git+https://... or file:../lib
        return Package(name, None, "npm", source, direct,
                       note=f"installed from a link ({version}), can't check")
    return Package(name, version, "npm", source, direct)


def parse_manual_rows(rows):
    """
    Read packages typed in by hand.
    rows: list of dicts with keys "name", "version", "ecosystem".
    """
    packages, problems = [], []
    for number, row in enumerate(rows, start=1):
        name = str(row.get("name") or "").strip()
        version = str(row.get("version") or "").strip()
        ecosystem = str(row.get("ecosystem") or "").strip()
        if not name:
            continue
        if ecosystem not in SUPPORTED_ECOSYSTEMS:
            problems.append(f"Row {number}: unknown ecosystem '{ecosystem}' for {name}")
            continue
        if ecosystem == "PyPI":
            name = normalise_pypi_name(name)
        if version:
            packages.append(Package(name, version, ecosystem, "manual"))
        else:
            packages.append(Package(name, None, ecosystem, "manual",
                                    note="no version given, can't check"))
    return _remove_duplicates(packages), problems


def parse_file(filename: str, text: str):
    """Pick the right reader based on the file name (or its contents)."""
    lower = filename.lower()
    if lower.endswith(".json") or text.lstrip().startswith("{"):
        return parse_package_lock(text, filename)
    return parse_requirements(text, filename)


def _remove_duplicates(packages):
    """Keep one copy of each (ecosystem, name, version). Direct wins over indirect."""
    unique = {}
    for package in packages:
        if package.key in unique:
            unique[package.key].direct = unique[package.key].direct or package.direct
        else:
            unique[package.key] = package
    return list(unique.values())


# ---------------------------------------------------------------------------
# Part B: the report
# ---------------------------------------------------------------------------

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "None", "Unknown"]


def build_summary(packages, findings):
    """Counts shown at the top of the report page."""
    by_severity = {level: 0 for level in SEVERITY_ORDER}
    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1

    vulnerable = {f.package.key for f in findings}
    return {
        "packages_total": len(packages),
        "packages_checked": sum(1 for p in packages if p.can_be_checked),
        "packages_not_checked": sum(1 for p in packages if not p.can_be_checked),
        "packages_vulnerable": len(vulnerable),
        "vulnerabilities_total": len(findings),
        "by_severity": by_severity,
    }


def findings_to_rows(findings):
    """Turn findings into simple dictionaries, one per row of the results table."""
    rows = []
    for f in findings:
        rows.append({
            "Severity": f.severity,
            "Score": f.score,
            "Package": f.package.name,
            "Version": f.package.version,
            "Ecosystem": f.package.ecosystem,
            "ID": f.vulnerability.id,
            "Other IDs": ", ".join(f.vulnerability.aliases),
            "Summary": f.vulnerability.summary,
            "Weakness": ", ".join(f.vulnerability.cwe_ids),
            "Fixed in": ", ".join(f.vulnerability.fixed_versions),
            "Score source": f.score_source,
        })
    return rows


def findings_to_csv(findings) -> str:
    """The CSV file the user can download."""
    rows = findings_to_rows(findings)
    output = io.StringIO()
    columns = list(rows[0].keys()) if rows else ["Severity", "Score", "Package", "Version", "ID"]
    writer = csv.DictWriter(output, fieldnames=columns)
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()
