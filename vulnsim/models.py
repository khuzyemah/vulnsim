"""
Shared data structures used by all four modules.

Every module passes these objects to the next one, so everyone in the group
should agree on them before changing anything here.

    Module 1 makes  -> Package
    Module 2 makes  -> Vulnerability (one per known flaw, duplicates merged)
    Module 3 makes  -> Finding (a Package + a Vulnerability + its score)
    Module 4 uses Findings to recommend versions and compare before/after
"""

from dataclasses import dataclass, field
from typing import Optional


# The ecosystems (package registries) OSV understands.
# The names must be spelled exactly like this when we send them to OSV.
SUPPORTED_ECOSYSTEMS = [
    "PyPI", "npm", "Go", "Maven", "crates.io", "RubyGems", "NuGet", "Packagist",
]


@dataclass
class Package:
    """One dependency of the project being scanned."""
    name: str
    version: Optional[str]          # None means "no exact version", so we can't check it
    ecosystem: str                  # e.g. "PyPI" or "npm"
    source: str = "manual"          # where it came from: file name or "manual"
    direct: bool = True             # False = indirect dependency (from package-lock.json)
    note: str = ""                  # e.g. "not pinned: >=2.0"

    @property
    def can_be_checked(self) -> bool:
        return bool(self.version)

    @property
    def key(self) -> tuple:
        """Used to find duplicates: the same package and version from two places."""
        return (self.ecosystem, self.name, self.version)


@dataclass
class Vulnerability:
    """One known flaw, after duplicate records (CVE / GHSA / PYSEC) are merged."""
    id: str                                      # the ID we show, a CVE ID when there is one
    aliases: list = field(default_factory=list)  # the other IDs of the same flaw
    summary: str = ""
    details: str = ""
    cvss_vector: Optional[str] = None            # e.g. "CVSS:3.1/AV:N/AC:L/..."
    cvss_version: Optional[str] = None           # "3.1", "3.0", "4.0" or None
    advisory_severity: Optional[str] = None      # label written by the advisory, e.g. "HIGH"
    cwe_ids: list = field(default_factory=list)  # e.g. ["CWE-94"]
    fixed_versions: list = field(default_factory=list)
    references: list = field(default_factory=list)
    published: str = ""

    @property
    def all_ids(self) -> list:
        return [self.id] + [a for a in self.aliases if a != self.id]


@dataclass
class Finding:
    """A vulnerability found in a specific package, with its risk assessment."""
    package: Package
    vulnerability: Vulnerability
    score: Optional[float] = None       # CVSS 3.x base score we calculated (None if not possible)
    severity: str = "Unknown"           # Critical / High / Medium / Low / None / Unknown
    score_source: str = ""              # how we got the severity, e.g. "calculated from CVSS 3.1"
    explanation: dict = field(default_factory=dict)  # plain-language text from Module 2
