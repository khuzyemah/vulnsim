"""
MODULE 2: Vulnerability Detection

1. Sends every package to the OSV API in one batch request.
2. Fetches the full record of every vulnerability OSV returns.
3. Merges duplicate records: the same flaw is often listed as a CVE, a GHSA
   (GitHub) and a PYSEC (Python) record, linked through their "aliases".
4. Pulls out what the other modules need: CVSS vector, advisory severity,
   CWE weakness IDs and fixed versions.
5. Explains each vulnerability in plain words (how it can be exploited,
   what an attacker could do, and what kind of weakness it is).

Network handling: every request has a timeout, failed requests are retried,
and every answer is saved in a cache folder. With "offline mode" on, the app
only uses the cache, so a demo still works if the lab internet is down.
"""

import hashlib
import json
import os
import time

import requests

from .models import Vulnerability

OSV_URL = "https://api.osv.dev/v1"
DEFAULT_CACHE_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".osv_cache")


class OSVError(Exception):
    """Raised when OSV can't be reached or gives an error."""


# ---------------------------------------------------------------------------
# Talking to OSV
# ---------------------------------------------------------------------------

class OSVClient:
    def __init__(self, cache_dir=DEFAULT_CACHE_DIR, offline=False,
                 timeout=10, retries=3, transport=None):
        """
        offline   - True = only use saved answers, never go online
        timeout   - seconds to wait for OSV before giving up on one attempt
        retries   - how many times to try a request before reporting an error
        transport - only used by the tests, to replace the real internet
        """
        self.cache_dir = cache_dir
        self.offline = offline
        self.timeout = timeout
        self.retries = retries
        self.transport = transport
        self.memory = {}                      # answers already seen in this run
        os.makedirs(cache_dir, exist_ok=True)

    # --- the cache -------------------------------------------------------

    def _cache_file(self, key):
        name = hashlib.sha256(json.dumps(key).encode()).hexdigest()
        return os.path.join(self.cache_dir, name + ".json")

    def _cache_get(self, key):
        """A saved answer, or None if we haven't asked this before."""
        memory_key = json.dumps(key)
        if memory_key in self.memory:
            return self.memory[memory_key]
        path = self._cache_file(key)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.memory[memory_key] = json.load(f)
            return self.memory[memory_key]
        return None

    def _cache_put(self, key, value):
        self.memory[json.dumps(key)] = value
        with open(self._cache_file(key), "w", encoding="utf-8") as f:
            json.dump(value, f)

    # --- sending requests -------------------------------------------------

    def _send_with_retries(self, method, path, body=None):
        url = f"{OSV_URL}{path}"
        last_problem = ""
        for attempt in range(1, self.retries + 1):
            try:
                if self.transport:                       # tests only
                    return self.transport(method, url, body)
                if method == "POST":
                    response = requests.post(url, json=body, timeout=self.timeout)
                else:
                    response = requests.get(url, timeout=self.timeout)
            except requests.RequestException as error:
                last_problem = f"could not connect ({error.__class__.__name__})"
            else:
                if response.status_code == 200:
                    return response.json()
                if response.status_code == 404:
                    return {}                            # unknown ID: treat as empty
                if response.status_code in (429, 500, 502, 503, 504):
                    last_problem = f"OSV is busy or down (HTTP {response.status_code})"
                else:
                    raise OSVError(f"OSV rejected the request (HTTP {response.status_code}): "
                                   f"{response.text[:200]}")
            if attempt < self.retries:
                time.sleep(attempt)                      # wait 1s, then 2s, ...
        raise OSVError(f"OSV could not be reached after {self.retries} tries: {last_problem}")

    # --- what the modules use ---------------------------------------------

    def query_batch(self, packages):
        """
        Ask OSV which vulnerabilities affect each package.
        Returns a list (same order as packages) of lists of vulnerability IDs.

        Packages we asked about before come from the cache. All the others are
        sent together in batches of up to 1000 (OSV's limit), and each answer
        is saved per package, so it can be reused later, even offline.
        """
        answers = [None] * len(packages)
        missing = []
        for i, package in enumerate(packages):
            cached = self._cache_get(_cache_key_for(package))
            if cached is None:
                missing.append(i)
            else:
                answers[i] = cached

        if missing and self.offline:
            names = ", ".join(f"{packages[i].name} {packages[i].version}" for i in missing[:5])
            raise OSVError("Offline mode is on and these packages aren't saved yet: "
                           f"{names}. Run the scan once with internet first.")

        for start in range(0, len(missing), 1000):
            chunk = missing[start:start + 1000]
            body = {"queries": [_query_for(packages[i]) for i in chunk]}
            result_list = self._send_with_retries("POST", "/querybatch", body).get("results", [])
            for i, result in zip(chunk, result_list):
                ids = [v["id"] for v in result.get("vulns", [])]
                token = result.get("next_page_token")
                while token:                              # very long lists come in pages
                    page = self._send_with_retries(
                        "POST", "/query", dict(_query_for(packages[i]), page_token=token))
                    ids += [v["id"] for v in page.get("vulns", [])]
                    token = page.get("next_page_token")
                answers[i] = ids
                self._cache_put(_cache_key_for(packages[i]), ids)
        return answers

    def get_record(self, vuln_id):
        """The full OSV record of one vulnerability (from the cache if saved)."""
        key = ["vuln", vuln_id]
        record = self._cache_get(key)
        if record is None:
            if self.offline:
                raise OSVError(f"Offline mode is on and {vuln_id} isn't saved yet.")
            record = self._send_with_retries("GET", f"/vulns/{vuln_id}")
            self._cache_put(key, record)
        return record

    def check_version(self, name, ecosystem, version):
        """Used by Module 4: which merged vulnerabilities affect this exact version?"""
        from .models import Package
        package = Package(name, version, ecosystem)
        results, errors = detect([package], self)
        if errors and package.key not in results:
            raise OSVError(errors[0])
        return results.get(package.key, [])


def _cache_key_for(package):
    return ["query", package.ecosystem, package.name, package.version]


def _query_for(package):
    return {"package": {"name": package.name, "ecosystem": package.ecosystem},
            "version": package.version}


# ---------------------------------------------------------------------------
# Detection: query, fetch, merge
# ---------------------------------------------------------------------------

def detect(packages, client, progress=None):
    """
    Find the known vulnerabilities of every package that has an exact version.

    progress - optional function the app uses to show each step live. It is
               called as progress(stage, done, total, text) with stage
               "batch", "fetch" or "merged".

    Returns (results, errors):
        results - dict: package.key -> list of merged Vulnerability objects
        errors  - list of strings (empty if everything worked)
    """
    report = progress or (lambda stage, done, total, text: None)
    checkable = [p for p in packages if p.can_be_checked]
    results, errors = {}, []
    if not checkable:
        return results, errors

    try:
        ids_per_package = client.query_batch(checkable)
    except OSVError as error:
        return results, [str(error)]

    total_ids = sum(len(ids) for ids in ids_per_package)
    affected = sum(1 for ids in ids_per_package if ids)
    report("batch", affected, len(checkable),
           f"OSV returned {total_ids} records for {affected} of {len(checkable)} packages")

    done, raw_records = 0, 0
    for package, ids in zip(checkable, ids_per_package):
        records = []
        for vuln_id in ids:
            done += 1
            report("fetch", done, total_ids, f"{package.name} {package.version}: {vuln_id}")
            try:
                record = client.get_record(vuln_id)
            except OSVError as error:
                errors.append(f"{vuln_id}: {error}")
                continue
            if record:
                records.append(record)
        raw_records += len(records)
        results[package.key] = merge_records(records, package)

    merged = sum(len(v) for v in results.values())
    report("merged", merged, raw_records,
           f"Merged {raw_records} records into {merged} unique vulnerabilities")
    return results, errors


def merge_records(records, package):
    """
    Group records that describe the same flaw, then merge each group into one
    Vulnerability. Two records belong together when one lists the other's ID
    in its "aliases" (this is a small union-find).
    """
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        parent[find(a)] = find(b)

    for record in records:
        find(record["id"])
        for alias in record.get("aliases", []):
            union(record["id"], alias)

    groups = {}
    for record in records:
        groups.setdefault(find(record["id"]), []).append(record)

    merged = [_merge_group(group, package) for group in groups.values()]
    merged.sort(key=lambda v: v.id)
    return merged


def _merge_group(group, package):
    all_ids = []
    for record in group:
        for i in [record["id"]] + record.get("aliases", []):
            if i not in all_ids:
                all_ids.append(i)

    # Show the CVE ID if there is one (it's the ID people know), else GHSA, else the first.
    display_id = (next((i for i in sorted(all_ids) if i.startswith("CVE-")), None)
                  or next((i for i in all_ids if i.startswith("GHSA-")), None)
                  or all_ids[0])

    vuln = Vulnerability(id=display_id, aliases=[i for i in all_ids if i != display_id])

    # GitHub (GHSA) records usually have the best summary and severity, so read them first.
    ordered = sorted(group, key=lambda r: 0 if r["id"].startswith("GHSA-") else 1)
    best_rank = 0
    for record in ordered:
        vector, version = _best_vector(record)
        rank = {"3.1": 4, "3.0": 3, "4.0": 2}.get(version, 0)
        if rank > best_rank:
            vuln.cvss_vector, vuln.cvss_version, best_rank = vector, version, rank

        db = record.get("database_specific") or {}
        if not vuln.advisory_severity and isinstance(db.get("severity"), str):
            vuln.advisory_severity = db["severity"].upper()
        for cwe in db.get("cwe_ids", []) or []:
            if cwe not in vuln.cwe_ids:
                vuln.cwe_ids.append(cwe)

        if not vuln.summary and record.get("summary"):
            vuln.summary = record["summary"].strip()
        if len(record.get("details", "")) > len(vuln.details):
            vuln.details = record["details"].strip()
        if not vuln.published and record.get("published"):
            vuln.published = record["published"][:10]

        for fixed in _fixed_versions(record, package):
            if fixed not in vuln.fixed_versions:
                vuln.fixed_versions.append(fixed)
        for ref in record.get("references", []):
            url = ref.get("url")
            if url and url not in vuln.references:
                vuln.references.append(url)

    if not vuln.summary:                      # PYSEC records often have no summary
        vuln.summary = (vuln.details.split("\n")[0][:200]) if vuln.details else "No summary given."
    return vuln


def _best_vector(record):
    """Return (vector, version) of the best CVSS vector in a record, e.g. ('CVSS:3.1/...', '3.1')."""
    candidates = list(record.get("severity", []) or [])
    for affected in record.get("affected", []):
        candidates += affected.get("severity", []) or []
    found = {}
    for item in candidates:
        score = item.get("score", "")
        if score.startswith("CVSS:3.1/"):
            found["3.1"] = score
        elif score.startswith("CVSS:3.0/"):
            found["3.0"] = score
        elif score.startswith("CVSS:4.0/"):
            found["4.0"] = score
    for version in ("3.1", "3.0", "4.0"):
        if version in found:
            return found[version], version
    return None, None


def _same_package(affected_package, package):
    name = affected_package.get("name", "")
    ecosystem = affected_package.get("ecosystem", "").split(":")[0]   # "Debian:11" -> "Debian"
    if ecosystem != package.ecosystem:
        return False
    if package.ecosystem == "PyPI":
        from .module1_input import normalise_pypi_name
        return normalise_pypi_name(name) == normalise_pypi_name(package.name)
    return name == package.name


def _fixed_versions(record, package):
    """The versions OSV says fix this flaw, for this package only."""
    fixed = []
    for affected in record.get("affected", []):
        if not _same_package(affected.get("package", {}), package):
            continue
        for rng in affected.get("ranges", []):
            if rng.get("type") == "GIT":            # git ranges use commit hashes, not versions
                continue
            for event in rng.get("events", []):
                if "fixed" in event and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
    return fixed


# ---------------------------------------------------------------------------
# Plain-language explanation
# ---------------------------------------------------------------------------

ATTACK_VECTOR = {
    "N": "over the network, so an attacker anywhere on the internet could try it",
    "A": "from the same local network, such as the same Wi-Fi or office network",
    "L": "only by someone already on the machine, or by tricking a user into opening a file",
    "P": "only with physical access to the device",
}
COMPLEXITY = {
    "L": "No special conditions are needed, so the attack is easy to repeat.",
    "H": "It only works under specific conditions the attacker can't control, so it is harder to pull off.",
}
PRIVILEGES = {
    "N": "no account or login",
    "L": "a normal user account",
    "H": "an administrator account",
}
USER_INTERACTION = {
    "N": "without any action from a victim",
    "R": "but a victim has to do something first, like opening a link or a file",
    "P": "but a victim has to do something first, like opening a link or a file",
    "A": "but a victim has to actively do something first, like clicking or installing",
}
IMPACT_TEXT = {
    "C": {"H": "read all the data the program can access",
          "L": "read some data they shouldn't see"},
    "I": {"H": "change any data, or even run their own code",
          "L": "change some data"},
    "A": {"H": "crash the program or make it completely unusable",
          "L": "slow it down or partly disrupt it"},
}

CWE_NAMES = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-74": "Injection",
    "CWE-77": "Command Injection",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting (XSS)",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-113": "HTTP Response Splitting",
    "CWE-116": "Improper Encoding or Escaping of Output",
    "CWE-125": "Out-of-bounds Read",
    "CWE-190": "Integer Overflow",
    "CWE-200": "Exposure of Sensitive Information",
    "CWE-269": "Improper Privilege Management",
    "CWE-287": "Improper Authentication",
    "CWE-295": "Improper Certificate Validation",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-327": "Broken or Risky Cryptographic Algorithm",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-416": "Use After Free",
    "CWE-434": "Unrestricted Upload of Dangerous File Type",
    "CWE-444": "HTTP Request Smuggling",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-601": "Open Redirect",
    "CWE-611": "XML External Entity (XXE)",
    "CWE-770": "Allocation of Resources Without Limits",
    "CWE-787": "Out-of-bounds Write",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-835": "Infinite Loop",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-917": "Expression Language Injection",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-1321": "Prototype Pollution",
    "CWE-1333": "Inefficient Regular Expression (ReDoS)",
    "CWE-1336": "Template Injection",
}


# For each weakness type: (what it is, how an attacker uses it, what it can lead to).
# Written in plain words for the explanation panel; based on the CWE descriptions at cwe.mitre.org.
CWE_INFO = {
    "CWE-20": ("The program does not properly check the data it receives before using it.",
               "The attacker sends unexpected or malformed input, such as wrong types, extreme lengths or special characters, that the program does not handle safely.",
               "Depending on where the input goes, it can crash the program or open the door to other attacks such as injection."),
    "CWE-22": ("The program builds a file path from user input without blocking '../' sequences, so the input can point outside the intended folder.",
               "The attacker supplies a file name like ../../etc/passwd so the program opens a file somewhere else on the server.",
               "Read sensitive files such as configuration files or passwords, or overwrite important files."),
    "CWE-74": ("Input is passed into a command, query or other interpreter without being made safe, so parts of it are treated as instructions.",
               "The attacker crafts input containing special characters or syntax that changes the meaning of the command.",
               "Run unintended commands or queries, depending on what receives the input."),
    "CWE-77": ("User input ends up inside a command that the program builds and runs.",
               "The attacker adds extra command syntax to the input so that their own command runs too.",
               "Run commands with the same permissions as the program."),
    "CWE-78": ("User input is placed into an operating-system shell command without being escaped.",
               "The attacker adds characters such as ; or && followed by their own command.",
               "Run any system command on the server, which often leads to a full takeover."),
    "CWE-79": ("The application puts user-supplied text into a web page without escaping it, so the browser runs it as script.",
               "The attacker plants a script in the page or sends the victim a crafted link; when the victim opens the page, the script runs in their browser.",
               "Steal session cookies, act as the victim, change what the page shows or redirect users to a malicious site."),
    "CWE-89": ("User input is inserted directly into a database query.",
               "The attacker enters SQL syntax, for example ' OR '1'='1, that changes what the query does.",
               "Read, change or delete database records, or log in without a password."),
    "CWE-94": ("The program lets input become part of code that it then runs, for example through a template engine or an eval-style function.",
               "The attacker supplies input that contains code, and the program executes it.",
               "Run any code with the program's permissions, potentially taking over the server."),
    "CWE-113": ("Input containing line breaks is placed into HTTP response headers.",
                "The attacker injects newline characters to add their own headers, or even a second response.",
                "Poison web caches, set malicious cookies or enable cross-site scripting."),
    "CWE-116": ("Output sent to another component is not encoded correctly, so special characters keep their special meaning.",
                "The attacker includes characters that the receiving component interprets as commands or markup.",
                "Leads to injection attacks such as cross-site scripting or command injection."),
    "CWE-125": ("The program reads memory beyond the end of a buffer.",
                "The attacker sends specially sized or malformed input that makes the program read past its data.",
                "Leak sensitive data from memory, or crash the program."),
    "CWE-190": ("A calculation produces a number too large for its type, so it wraps around to a wrong value.",
                "The attacker supplies values that trigger the overflow, for example in a size calculation.",
                "Wrong memory allocation, crashes, or memory corruption."),
    "CWE-200": ("The program reveals information to people who should not see it.",
                "The attacker triggers the behaviour, such as an error message or a response, that discloses the data.",
                "Expose secrets or personal data, or details that help further attacks."),
    "CWE-269": ("The program does not correctly assign, check or drop permissions.",
                "The attacker uses an action that runs with more privileges than it should.",
                "Gain higher privileges than intended."),
    "CWE-287": ("The program does not properly verify who a user is.",
                "The attacker bypasses or tricks the login check.",
                "Access accounts or functions without valid credentials."),
    "CWE-295": ("The program does not properly check TLS/SSL certificates.",
                "An attacker on the network presents a fake certificate and intercepts the connection (a man-in-the-middle attack).",
                "Read or change data that encryption should protect, including passwords."),
    "CWE-306": ("An important function can be used without logging in.",
                "The attacker simply calls that function directly.",
                "Perform sensitive actions without any credentials."),
    "CWE-319": ("Sensitive data is sent over the network without encryption.",
                "An attacker who can watch the network traffic reads it.",
                "Steal passwords, tokens or personal data."),
    "CWE-327": ("The program uses a weak or outdated cryptographic algorithm.",
                "The attacker uses known weaknesses of the algorithm to break the protection.",
                "Decrypt or forge protected data."),
    "CWE-352": ("The application cannot tell whether a request was really intended by the logged-in user.",
                "The attacker tricks a logged-in victim into opening a page that silently sends a request to the application.",
                "Perform actions as the victim, such as changing settings or making transactions."),
    "CWE-400": ("The program does not limit how much memory, CPU or other resources a request can use.",
                "The attacker sends requests or input designed to use huge amounts of resources.",
                "Slow the service down or crash it (denial of service)."),
    "CWE-416": ("The program keeps using memory after it has been released.",
                "The attacker arranges for that memory to be reused with data they control.",
                "Crash the program or, in the worst case, run the attacker's code."),
    "CWE-434": ("The program accepts uploaded files without checking their type.",
                "The attacker uploads a script file and then gets the server to run it.",
                "Run code on the server."),
    "CWE-444": ("Two servers, such as a proxy and a backend, disagree on where one HTTP request ends and the next begins.",
                "The attacker sends an ambiguous request that hides a second request inside it.",
                "Bypass security controls, poison caches or hijack other users' requests."),
    "CWE-476": ("The program uses a pointer that is empty (NULL).",
                "The attacker sends input that leads the program into that state.",
                "Usually crashes the program (denial of service)."),
    "CWE-502": ("The program rebuilds objects from data supplied by a user, for example with YAML or pickle loaders.",
                "The attacker sends specially crafted data that creates dangerous objects when it is loaded.",
                "Often leads to running the attacker's code on the server."),
    "CWE-601": ("The application redirects users to a web address taken from the request without checking it.",
                "The attacker sends a trusted-looking link that redirects the victim to a malicious site.",
                "Phishing and password theft that borrows the trusted site's name."),
    "CWE-611": ("An XML parser processes external entity references in untrusted XML.",
                "The attacker sends XML that refers to local files or internal web addresses.",
                "Read files on the server, reach internal systems or cause a denial of service."),
    "CWE-770": ("The program allocates resources such as memory, connections or files without any limit.",
                "The attacker makes many requests or sends huge inputs.",
                "Use up resources and make the service unavailable."),
    "CWE-787": ("The program writes data beyond the end of a buffer.",
                "The attacker supplies input that overflows the buffer.",
                "Corrupt memory, crash the program or run the attacker's code."),
    "CWE-798": ("A password or key is written directly into the code.",
                "The attacker finds the credentials in the source code or the program file and uses them.",
                "Log in to systems or services as the application."),
    "CWE-835": ("Certain input makes a loop that never ends.",
                "The attacker sends that input.",
                "Freeze the program and use up the CPU (denial of service)."),
    "CWE-862": ("The program does not check whether a user is allowed to perform an action.",
                "The attacker performs the action directly, for example by calling the endpoint.",
                "Access or change data they should not."),
    "CWE-863": ("The program checks permissions, but the check is wrong.",
                "The attacker finds a request that the faulty check lets through.",
                "Access or change data they should not."),
    "CWE-917": ("Input is evaluated as an expression-language statement by the framework.",
                "The attacker supplies an expression that the framework evaluates.",
                "Read data or run code on the server."),
    "CWE-918": ("The server fetches a web address supplied by the user without restricting where it can go.",
                "The attacker makes the server request internal addresses or cloud metadata services.",
                "Reach internal systems, steal cloud credentials or scan the internal network."),
    "CWE-1321": ("JavaScript code merges user-controlled keys such as __proto__ into objects, which changes the base prototype shared by every object.",
                 "The attacker sends JSON or query data containing __proto__ or constructor.prototype keys.",
                 "Change how the application behaves, bypass checks, cause crashes or sometimes run code."),
    "CWE-1333": ("A regular expression takes an extremely long time on certain inputs.",
                 "The attacker sends a carefully crafted string that makes the regular expression backtrack heavily.",
                 "Freeze the program and use up the CPU (denial of service)."),
    "CWE-1336": ("User input is placed into a template that the template engine then evaluates.",
                 "The attacker includes template syntax, for example {{ ... }}, that the engine runs.",
                 "Read data or run code on the server."),
}


def vector_metrics(vector):
    """'CVSS:3.1/AV:N/AC:L/...' -> {'AV': 'N', 'AC': 'L', ...}"""
    if not vector:
        return {}
    parts = vector.split("/")[1:]
    return dict(part.split(":", 1) for part in parts if ":" in part)


def explain(vuln):
    """
    Build a plain-language explanation of a vulnerability from its CVSS vector and CWE IDs.
    Returns a dict with:
        what        - what kind of weakness this is
        attack      - how an attacker typically exploits this kind of weakness
        how         - the attack conditions from the CVSS vector (network? login? victim action?)
        impact      - what a successful attacker could do, from the CVSS vector
        consequence - what this kind of weakness typically leads to
        weakness    - the CWE IDs and their names
    Works for CVSS 3.x and 4.0 vectors (4.0 names the impacts VC, VI, VA).
    """
    metrics = vector_metrics(vuln.cvss_vector)

    if not metrics:
        how = ("The advisory has no CVSS vector, so the exact attack conditions are not listed. "
               "Read the advisory text and links for details.")
        impact = "Not stated in the advisory."
    else:
        how = (f"It can be exploited {ATTACK_VECTOR.get(metrics.get('AV'), 'in an unknown way')}. "
               f"The attacker needs {PRIVILEGES.get(metrics.get('PR'), 'unknown access')}, "
               f"{USER_INTERACTION.get(metrics.get('UI'), 'with unknown user involvement')}. "
               f"{COMPLEXITY.get(metrics.get('AC'), '')}")
        if metrics.get("AT") == "P":                       # CVSS 4.0 only
            how += " Some extra conditions must also be in place (attack requirements)."
        if metrics.get("S") == "C" or "H" in (metrics.get("SC"), metrics.get("SI"), metrics.get("SA")):
            how += " The damage can spread beyond the vulnerable package to other parts of the system."

        harms = []
        for letter in ("C", "I", "A"):
            level = metrics.get(letter) or metrics.get("V" + letter)   # 3.x uses C, 4.0 uses VC
            text = IMPACT_TEXT[letter].get(level)
            if text:
                harms.append(text)
        if harms:
            impact = "A successful attacker could " + _join(harms) + "."
        else:
            impact = "No direct harm to data or availability is listed."

    known = next((c for c in vuln.cwe_ids if c in CWE_INFO), None)
    if known:
        what, attack, consequence = CWE_INFO[known]
        what = f"{CWE_NAMES[known]}: {what[0].lower()}{what[1:]}"
    else:
        what = ("The advisory does not name a common weakness type. "
                f"In short: {vuln.summary}" if vuln.summary else "The advisory does not describe the weakness.")
        attack = "See the advisory text below for how this flaw is triggered."
        consequence = ""

    weakness = ", ".join(f"{c} ({CWE_NAMES.get(c, 'see cwe.mitre.org')})" for c in vuln.cwe_ids) \
        or "The advisory doesn't name a weakness type."

    return {"what": what, "attack": attack, "how": how, "impact": impact,
            "consequence": consequence, "weakness": weakness}


def advisory_excerpt(vuln, limit=600):
    """The first part of the advisory's own description, cleaned up for display."""
    text = vuln.details or ""
    lines = [line.strip() for line in text.splitlines()]
    lines = [line.lstrip("#").strip() for line in lines if line and not line.startswith("```")]
    text = " ".join(lines)
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0] + " …"
    return text


def _join(items):
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + " and " + items[-1]
