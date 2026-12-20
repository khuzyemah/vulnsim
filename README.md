# VulnSim: Software Vulnerability Assessment Simulator

VulnSim scans a project's dependencies for known vulnerabilities using live data
from [OSV.dev](https://osv.dev), scores each one with our own CVSS 3.1 calculator,
recommends safe versions, and lets you simulate updates before installing anything.

Introduction to Cyber Security (Lab), submitted to Mr. Muhammad Mujtaba Zaid.

| Module | File | Member |
| --- | --- | --- |
| 1. Software Dependency Identification (+ report) | `vulnsim/module1_input.py` | Syed Uzair Zahid Naqvi |
| 2. Vulnerability Detection | `vulnsim/module2_detection.py` | Raja Muhammad Ibrahim |
| 3. Security Risk Assessment | `vulnsim/module3_risk.py` | Muhammad Khuzyemah Saqib |
| 4. Patch Recommendation and Simulation | `vulnsim/module4_patch.py` | Haris Ahmad Siddiqui |

`vulnsim/models.py` holds the shared data types, `app.py` is the web page that connects everything, and `ui.py` only controls the look (colours, cards, layout).

## Quick start (no typing)

**Windows:** double-click `run_vulnsim.bat`. The first time, it sets everything up
(a few minutes, needs internet). After that it starts straight away and opens the
app in your browser. Close the black window to stop the app. For a desktop icon,
right-click `run_vulnsim.bat` → **Send to** → **Desktop (create shortcut)**.

**macOS / Linux:** run `./run_vulnsim.sh`.

You still need Python 3.10 or newer installed (on Windows, tick
"Add python.exe to PATH" during setup).

## Setup by hand

You need Python 3.10 or newer.

```bash
# Windows
python -m venv .venv
.venv\Scripts\activate

# macOS / Linux
python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

## Run the app

```bash
streamlit run app.py
```

It opens in your browser at http://localhost:8501.

1. **Packages tab:** upload a `requirements.txt` or `package-lock.json`, type packages in, or use the sample files. Then press **Scan for vulnerabilities**.
2. **Vulnerabilities tab:** results sorted by severity, colour-coded. Open any row to see how it can be exploited, its impact, its weakness type (CWE), and our CVSS calculation.
3. **Patch and simulate tab:** press **Find safe versions**, change any version if you like, then press **Run simulation** to see the before-and-after comparison.
4. **Report tab:** summary counts and CSV downloads.

## Presenting it (10–15 minutes)

The app opens on a welcome screen. Press **▶ Start demo** to load the two sample projects,
then move through the four steps with the big **Next →** button. Each step's header shows the
module and who presents it, and the progress bar at the top stays on screen. Presentation mode
(in the sidebar, on by default) shows each action slightly slower so the audience can follow.

1. **Uzair · Step 1 Identify:** the package counts and list, the skipped lines, and the indirect npm dependencies.
2. **Ibrahim · Step 2 Detect:** press **Scan with OSV.dev** and talk through the live log, then open a vulnerability card.
3. **Khuzyemah · Step 3 Assess:** the risk summary pop-up, the chart, then switch to **CVSS calculator** and change a metric live.
4. **Haris · Step 4 Patch:** **Find safe versions** (the re-check loop), **Run simulation** for before → after, and download the report.

## Offline mode (backup for the demo)

Every answer from OSV is saved in the `.osv_cache` folder. Tick **Offline mode** in
the sidebar to use only saved answers. **Before the final lab, run the full demo
once with internet** (scan, find safe versions, simulate), so everything you'll show
is saved. Then it works even if the lab internet is down.

## Run the tests

```bash
python -m pytest
```

The tests don't need the internet: `tests/fake_osv.py` is a tiny fake OSV with
made-up records. `tests/test_module3.py` checks our CVSS calculator against 20
reference vectors with known official scores. Check a few on
[NVD](https://nvd.nist.gov) yourselves and add them.

## How the data flows

```
file or typed list
   │  Module 1: parse_file() / parse_manual_rows()        -> Package objects
   ▼
   │  Module 2: detect()  (OSV batch query, fetch records, merge by alias)
   ▼                                                      -> Vulnerability objects
   │  Module 3: build_findings()  (CVSS 3.1 score, severity, sort)
   ▼                                                      -> Finding objects
   │  Module 4: recommend_all()  (fixed versions + re-check loop)
   │            simulate() + compare()  (re-scan changed versions, before/after)
   ▼
   Module 1: build_summary(), findings_to_csv()          -> report + CSV
```

## Key functions to explain in the defence

- **Module 1:** `parse_requirements` (comments, extras, markers, unpinned lines), `parse_package_lock` (lockfile v1 vs v2/v3, direct vs indirect), `build_summary`, `findings_to_csv`.
- **Module 2:** `OSVClient.query_batch` (batching, cache, offline), `_send_with_retries` (timeouts, retries), `merge_records` (union-find on aliases), `explain` (vector → plain words).
- **Module 3:** `base_score_details` (ISS, impact, exploitability, scope changed), `roundup` (why plain rounding is wrong), `assess` (v4 / no-vector fallback).
- **Module 4:** `version_key` (PyPI vs npm ordering), `recommend` (lowest possible fix, re-check loop, incomplete fixes), `simulate`, `compare`.

## Limits

- Only versions known to OSV can be checked; unpinned packages are listed but skipped.
- CVSS 4.0-only records use the advisory's own rating, since the 3.1 formulas don't apply.
- Recommendations cover PyPI and npm; other ecosystems show the listed fixed versions.
- "No known vulnerabilities" means none are published yet, not that a version is guaranteed safe.
