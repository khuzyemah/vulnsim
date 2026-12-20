"""
VulnSim: Software Vulnerability Assessment Simulator
The Streamlit web page that connects the four modules, as a guided four-step demo.

Run it with:   streamlit run app.py      (or double-click run_vulnsim.bat)
"""

import glob
import os
import shutil
import time

import altair as alt
import pandas as pd
import streamlit as st

import ui
from vulnsim.models import SUPPORTED_ECOSYSTEMS, Vulnerability
from vulnsim import module1_input as m1
from vulnsim import module2_detection as m2
from vulnsim import module3_risk as m3
from vulnsim import module4_patch as m4

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES_DIR = os.path.join(HERE, "samples")

# (number, short name, title, one-line description)
STEPS = [
    (1, "Identify", "Identify dependencies",
     "Read the project's files and list every package and version."),
    (2, "Detect", "Detect vulnerabilities",
     "Check every package against OSV.dev, the public vulnerability database."),
    (3, "Assess", "Assess the risk",
     "Score each vulnerability with our own CVSS 3.1 calculator."),
    (4, "Patch", "Patch and simulate",
     "Find verified safe versions and test the update before installing anything."),
]

st.set_page_config(page_title="VulnSim", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="collapsed")
ui.apply_style()

state = st.session_state
FRESH = {
    "packages": [], "problems": [], "findings": [], "scan_errors": [], "scan_stats": {},
    "scanned": False, "recommendations": [], "comparison": None, "sim_errors": [],
    "risk_popup_pending": False,
}
state.setdefault("page", "welcome")
for name, default in FRESH.items():
    state.setdefault(name, default)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_client():
    return m2.OSVClient(offline=state.get("offline", False))


def pause(seconds):
    """Presentation mode slows the steps down a little so the audience can follow."""
    if state.get("presentation", False):
        time.sleep(seconds)


def severity_style(value):
    bg = ui.SEVERITY_BG.get(value)
    if not bg:
        return ""
    return f"background-color:{bg};color:{ui.SEVERITY_TEXT.get(value, '#fff')};font-weight:700"


def show_table(rows, colour_column=None, height=None):
    frame = pd.DataFrame(rows)
    data = frame.style.map(severity_style, subset=[colour_column]) \
        if colour_column and not frame.empty else frame
    kwargs = {"height": height} if height else {}
    st.dataframe(data, hide_index=True, width="stretch", **kwargs)


def severity_colour_scale(levels):
    return alt.Scale(domain=levels, range=[ui.SEVERITY_BG[s] for s in levels])


def cache_size():
    return len(glob.glob(os.path.join(m2.DEFAULT_CACHE_DIR, "*.json")))


def reset_results():
    """Forget everything after the package list (used when the input changes)."""
    for name in ("findings", "scan_errors", "scan_stats", "scanned", "recommendations",
                 "comparison", "sim_errors", "risk_popup_pending"):
        state[name] = FRESH[name] if not isinstance(FRESH[name], (list, dict)) else type(FRESH[name])()


def set_packages(packages, problems):
    state.packages, state.problems = packages, problems
    reset_results()


def read_samples(names):
    packages, problems = [], []
    for name in names:
        with open(os.path.join(SAMPLES_DIR, name), encoding="utf-8") as f:
            found, issues = m1.parse_file(name, f.read())
        packages += found
        problems += [f"{name}: {p}" for p in issues]
    return packages, problems


def sample_names():
    return sorted(os.path.basename(p) for p in glob.glob(os.path.join(SAMPLES_DIR, "*"))
                  if not p.endswith(".md"))


# --- navigation (button callbacks) -----------------------------------------

def go(page):
    state.page = page
    if isinstance(page, int):
        state.furthest = max(state.get("furthest", 1), page)
    if page == 3 and state.get("risk_popup_pending"):
        state.risk_popup_pending = False
        state.show_risk_popup = True


def start_demo():
    names = [n for n in sample_names() if n.startswith("test_")] or sample_names()
    set_packages(*read_samples(names))
    state.page, state.furthest = 1, 1


def use_own_project():
    set_packages([], [])
    state.page, state.furthest = 1, 1


def start_over():
    for name, default in FRESH.items():
        state[name] = type(default)() if isinstance(default, (list, dict)) else default
    state.page, state.furthest = "welcome", 1


def done_steps():
    """A step counts as done once its work is finished and the demo has moved past it."""
    furthest = state.get("furthest", 1)
    done = set()
    if state.packages and furthest > 1:
        done.add(1)
    if state.scanned:
        done.add(2)
        if furthest > 3:
            done.add(3)
    if state.comparison:
        done.add(4)
    return done


def nav_bar(back=None, next_page=None, next_label="Next", next_enabled=True, extra=None):
    """Big Back / Next buttons at the bottom of every step."""
    with st.container(key="navbar"):
        left, mid, right = st.columns([1, 2, 1], vertical_alignment="center")
        if back is not None:
            left.button("←  Back", on_click=go, args=(back,), width="stretch", key=f"back_{state.page}")
        page = state.page
        mid.markdown(f'<div class="navpos">Step {page} of 4</div>', unsafe_allow_html=True)
        if next_page is not None:
            right.button(f"{next_label}  →", on_click=go, args=(next_page,), type="primary",
                         width="stretch", disabled=not next_enabled, key=f"next_{state.page}")
        elif extra:
            right.button(extra[0], on_click=extra[1], type="primary", width="stretch",
                         key=f"extra_{state.page}")


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    ui.sidebar_about()
    st.divider()
    ui.sidebar_title("CVSS severity scale")
    ui.severity_scale()
    st.divider()
    ui.sidebar_title("Settings")
    st.toggle("Presentation mode", key="presentation", value=True,
              help="Shows each step a little slower so the audience can follow along.")
    st.toggle("Offline mode", key="offline", value=False,
              help="Use only results saved from earlier scans, for when the internet is down.")
    if state.offline:
        ui.sidebar_status(False, f"Offline · {cache_size()} saved answers")
    else:
        ui.sidebar_status(True, "Online · live data from OSV.dev")
    if st.button("Clear saved OSV results", width="stretch"):
        shutil.rmtree(m2.DEFAULT_CACHE_DIR, ignore_errors=True)
        st.toast("Saved results cleared", icon="🧹")
    st.button("↺  Start over", on_click=start_over, width="stretch")


# ---------------------------------------------------------------------------
# Welcome screen
# ---------------------------------------------------------------------------

def page_welcome():
    ui.welcome_hero()
    _, a, b, _ = st.columns([1, 1.3, 1.3, 1], gap="medium")
    with a:
        st.button("▶  Start demo", on_click=start_demo, type="primary", width="stretch", key="big_demo")
    with b:
        st.button("📁  Use my own project", on_click=use_own_project, width="stretch", key="big_own")
    st.markdown('<p style="text-align:center;color:#8A6A62;font-size:.88rem;margin-top:6px">'
                'The demo loads two sample projects: a Python <code>requirements.txt</code> and a '
                'JavaScript <code>package-lock.json</code>.</p>', unsafe_allow_html=True)
    ui.module_strip(STEPS)


# ---------------------------------------------------------------------------
# Step 1 - Module 1: identify dependencies
# ---------------------------------------------------------------------------

def page_identify():
    if not state.packages:
        ui.section_title("Add your project's packages")
        method = st.radio("Input", ["📁 Upload files", "⌨️ Type packages", "🧪 Sample files"],
                          horizontal=True, label_visibility="collapsed")
        if method == "📁 Upload files":
            uploads = st.file_uploader("requirements.txt (Python) or package-lock.json (JavaScript)",
                                       type=["txt", "json"], accept_multiple_files=True)
            if uploads and st.button("Read files", type="primary", key="bigbtn"):
                packages, problems = [], []
                for upload in uploads:
                    text = upload.getvalue().decode("utf-8", errors="replace")
                    found, issues = m1.parse_file(upload.name, text)
                    packages += found
                    problems += [f"{upload.name}: {p}" for p in issues]
                set_packages(packages, problems)
                st.rerun()
        elif method == "⌨️ Type packages":
            edited = st.data_editor(
                pd.DataFrame([{"name": "jinja2", "version": "3.1.2", "ecosystem": "PyPI"},
                              {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}]),
                num_rows="dynamic", width="stretch",
                column_config={
                    "name": st.column_config.TextColumn("Package name"),
                    "version": st.column_config.TextColumn("Exact version"),
                    "ecosystem": st.column_config.SelectboxColumn(
                        "Ecosystem", options=SUPPORTED_ECOSYSTEMS, default="PyPI"),
                })
            if st.button("Use these packages", type="primary", key="bigbtn"):
                set_packages(*m1.parse_manual_rows(edited.to_dict("records")))
                st.rerun()
        else:
            names = sample_names()
            default = [n for n in names if n.startswith("test_")] or names
            chosen = st.multiselect("Sample files", names, default=default)
            if chosen and st.button("Read samples", type="primary", key="bigbtn"):
                set_packages(*read_samples(chosen))
                st.rerun()
        nav_bar(back="welcome", next_page=2, next_label="Next: Detect", next_enabled=False)
        return

    packages = state.packages
    checked = sum(1 for p in packages if p.can_be_checked)
    direct = sum(1 for p in packages if p.direct)
    ui.kpis([
        (len(packages), "packages found", True),
        (checked, "can be checked", False),
        (len(packages) - checked, "skipped (no exact version)", False),
        (len(packages) - direct, "indirect dependencies", False),
    ])
    sources = " · ".join(sorted({p.source for p in packages}))
    st.caption(f"Read from: {sources}")
    show_table([{"Package": p.name, "Version": p.version or "—", "Ecosystem": p.ecosystem,
                 "Type": "direct" if p.direct else "indirect",
                 "Status": p.note or "✓ ready to check"} for p in packages], height=330)
    if state.problems:
        with st.expander(f"Lines we skipped ({len(state.problems)})"):
            for problem in state.problems:
                st.write(f"⚠️ {problem}")
    st.button("Change input", on_click=lambda: set_packages([], []))
    nav_bar(back="welcome", next_page=2, next_label="Next: Detect", next_enabled=checked > 0)


# ---------------------------------------------------------------------------
# Step 2 - Module 2: detect vulnerabilities
# ---------------------------------------------------------------------------

def run_scan():
    packages = state.packages
    checkable = [p for p in packages if p.can_be_checked]
    stats = {}
    with st.status("Scanning your dependencies...", expanded=True) as status:
        st.write(f"📦 {len(checkable)} packages ready to check"
                 + (f", {len(packages) - len(checkable)} skipped (no exact version)"
                    if len(packages) > len(checkable) else ""))
        pause(0.7)
        st.write(f"🌐 Sending all {len(checkable)} packages to OSV.dev in one batch request...")
        pause(0.6)
        bar = st.progress(0.0, text="Waiting for OSV...")

        def progress(stage, done, total, text):
            if stage == "batch":
                stats["affected"], stats["checked"] = done, total
                st.write(f"↳ {text}")
                pause(0.6)
            elif stage == "fetch":
                bar.progress(done / max(total, 1), text=f"Fetching record {done} of {total} · {text}")
                pause(0.04)
            elif stage == "merged":
                stats["unique"], stats["records"] = done, total
                bar.progress(1.0, text="All records fetched")
                st.write(f"🔗 {text} (CVE, GHSA and PYSEC duplicates joined by alias)")
                pause(0.6)

        results, errors = m2.detect(packages, get_client(), progress=progress)
        if errors and not results:
            status.update(label="Scan failed", state="error", expanded=True)
            state.scan_errors = errors
            return
        st.write("🧮 Scoring each vulnerability (Module 3)...")
        findings = m3.build_findings(packages, results, m2.explain)
        pause(0.5)
        state.findings, state.scan_errors, state.scan_stats = findings, errors, stats
        state.scanned, state.recommendations, state.comparison = True, [], None
        state.risk_popup_pending = bool(findings)
        status.update(label=f"Scan complete · {len(findings)} vulnerabilities found",
                      state="complete", expanded=False)
    st.toast(f"Found {len(findings)} vulnerabilities", icon="🛡️")


def metric_chips(vector):
    names = {"AV": "Attack vector", "AC": "Complexity", "PR": "Privileges", "UI": "User action",
             "S": "Scope", "C": "Confidentiality", "I": "Integrity", "A": "Availability"}
    words = {"AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
             "AC": {"L": "Low", "H": "High"}, "PR": {"N": "None", "L": "Low", "H": "High"},
             "UI": {"N": "None", "R": "Required"}, "S": {"U": "Unchanged", "C": "Changed"},
             "C": {"H": "High", "L": "Low", "N": "None"}, "I": {"H": "High", "L": "Low", "N": "None"},
             "A": {"H": "High", "L": "Low", "N": "None"}}
    metrics = m2.vector_metrics(vector)
    return "".join(f'<span class="pill">{names[k]}: <b>{words[k].get(metrics[k], metrics[k])}</b></span>'
                   for k in names if k in metrics)


def vulnerability_details(f, open_first=False):
    v = f.vulnerability
    with st.expander("🔎  Explain this vulnerability", expanded=open_first):
        ui.explain_panel(f.explanation, m2.advisory_excerpt(v), f"https://osv.dev/vulnerability/{v.id}")
        if v.cvss_vector:
            ui.html(metric_chips(v.cvss_vector))
        st.markdown(f"**Weakness type:** {f.explanation.get('weakness', '')}  \n"
                    f"**Other IDs:** {', '.join(v.aliases) or 'none'}  \n"
                    f"**Fixed in:** {', '.join(v.fixed_versions) or 'no fix listed'}  \n"
                    f"**Severity source:** {f.score_source}")
        links = [f"https://osv.dev/vulnerability/{v.id}"] + v.references[:2]
        st.markdown(" · ".join(f"[source {i + 1}]({u})" for i, u in enumerate(links)))


def page_detect():
    checkable = [p for p in state.packages if p.can_be_checked]
    if not state.scanned:
        prompt = st.empty()                     # cleared once the scan starts
        with prompt.container():
            ui.center_note("🔍", f"Ready to check {len(checkable)} packages",
                           "One batch request to OSV.dev finds every known vulnerability in these versions.")
            _, mid, _ = st.columns([1, 1.4, 1])
            clicked = mid.button("🔍  Scan with OSV.dev", type="primary", width="stretch", key="big_scan",
                                 disabled=not checkable)
        if clicked:
            prompt.empty()
            run_scan()
        for error in state.scan_errors:
            st.error(error, icon="🚫")
        if not state.scanned:
            nav_bar(back=1, next_page=3, next_label="Next: Assess", next_enabled=False)
            return

    findings = state.findings
    stats = state.scan_stats
    affected = len({f.package.key for f in findings})
    ui.kpis([
        (len(findings), "vulnerabilities found", True),
        (affected, "packages affected", False),
        (f"{stats.get('records', len(findings))} → {stats.get('unique', len(findings))}",
         "records merged into unique flaws", False),
        (len(checkable) - affected, "packages clean", False),
    ])
    for error in state.scan_errors:
        st.warning(error, icon="⚠️")

    if not findings:
        ui.center_note("🎉", "No known vulnerabilities",
                       "None of the checked package versions has a published vulnerability.")
    else:
        top, side = st.columns([3, 1], vertical_alignment="bottom")
        search = top.text_input("Search", placeholder="Search by ID, package or word in the summary...",
                                label_visibility="collapsed")
        show_all = side.toggle("Show all", value=False)
        shown = [f for f in findings if not search or search.lower() in
                 (f.vulnerability.id + " " + " ".join(f.vulnerability.aliases) + " " +
                  f.package.name + " " + f.vulnerability.summary).lower()]
        limit = len(shown) if show_all or search else 8
        for number, f in enumerate(shown[:limit]):
            ui.vuln_card(f)
            vulnerability_details(f, open_first=(number == 0))
        if len(shown) > limit:
            st.caption(f"{len(shown) - limit} more. Turn on **Show all** or search to see them.")
    st.button("↻  Scan again", on_click=lambda: state.update(scanned=False))
    nav_bar(back=1, next_page=3, next_label="Next: Assess")


# ---------------------------------------------------------------------------
# Step 3 - Module 3: assess the risk (overview + CVSS calculator)
# ---------------------------------------------------------------------------

METRIC_OPTIONS = {
    "AV": ("Attack Vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack Complexity", {"L": "Low", "H": "High"}),
    "PR": ("Privileges Required", {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User Interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", {"N": "None", "L": "Low", "H": "High"}),
    "I": ("Integrity", {"N": "None", "L": "Low", "H": "High"}),
    "A": ("Availability", {"N": "None", "L": "Low", "H": "High"}),
}
EXAMPLES = {
    "PyYAML · CVE-2020-14343": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "Log4Shell · CVE-2021-44228": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "Heartbleed · CVE-2014-0160": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "lodash · CVE-2021-23337": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
    "requests · CVE-2024-35195": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N",
    "Reflected XSS (typical)": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
}
for _key, _value in m2.vector_metrics(EXAMPLES["PyYAML · CVE-2020-14343"]).items():
    state.setdefault(f"cv_{_key}", _value)


def load_example():
    choice = state.get("cv_example")
    vector = EXAMPLES.get(choice) or state.get("cv_from_scan", {}).get(choice)
    if vector:
        for key, value in m2.vector_metrics(vector).items():
            if key in METRIC_OPTIONS:
                state[f"cv_{key}"] = value


def cvss_calculator():
    st.caption("Change any metric and watch the score update. This is the same Module 3 code "
               "that scores every scan result.")
    from_scan = {f"{f.vulnerability.id} · {f.package.name} (from your scan)": f.vulnerability.cvss_vector
                 for f in state.findings if f.score is not None}
    state.cv_from_scan = from_scan
    st.selectbox("Load an example", ["Choose..."] + list(EXAMPLES) + list(from_scan),
                 key="cv_example", on_change=load_example)

    left, right = st.columns([3, 2], gap="large")
    with left:
        e, i = st.columns(2, gap="medium")
        with e:
            st.markdown("**Exploitability** · how easy is the attack?")
            for key in ("AV", "AC", "PR", "UI"):
                label, options = METRIC_OPTIONS[key]
                st.radio(label, list(options), key=f"cv_{key}", horizontal=True,
                         format_func=lambda v, o=options: o[v])
        with i:
            st.markdown("**Impact** · how bad is the damage?")
            for key in ("S", "C", "I", "A"):
                label, options = METRIC_OPTIONS[key]
                st.radio(label, list(options), key=f"cv_{key}", horizontal=True,
                         format_func=lambda v, o=options: o[v])

    vector = "CVSS:3.1/" + "/".join(f"{k}:{state[f'cv_{k}']}" for k in METRIC_OPTIONS)
    d = m3.base_score_details(vector)
    with right:
        ui.big_score(d["score"], d["severity"], vector)
        w = d["weights"]
        st.markdown("**The working**")
        st.markdown(
            f"Impact sub-score = 1 − (1 − {w['C']})(1 − {w['I']})(1 − {w['A']}) = **{d['iss']:.4f}**  \n"
            + (f"Impact = 6.42 × ISS = **{d['impact']:.4f}**  \n" if state.cv_S == "U" else
               f"Impact = 7.52 × (ISS − 0.029) − 3.25 × (ISS − 0.02)¹⁵ = **{d['impact']:.4f}**  \n")
            + f"Exploitability = 8.22 × {w['AV']} × {w['AC']} × {w['PR']} × {w['UI']} = "
              f"**{d['exploitability']:.4f}**  \n"
            + ("Impact ≤ 0, so the score is **0.0**" if d["impact"] <= 0 else
               (f"Score = Roundup(min(Impact + Exploitability, 10)) = **{d['score']}**"
                if state.cv_S == "U" else
                f"Score = Roundup(min(1.08 × (Impact + Exploitability), 10)) = **{d['score']}**")))
    text = m2.explain(Vulnerability(id="lab", cvss_vector=vector, cvss_version="3.1"))
    st.info(f"**In plain words:** {text['how']} {text['impact']}", icon="💬")


def risk_overview():
    findings = state.findings
    summary = m1.build_summary(state.packages, findings)
    ui.severity_cards(summary["by_severity"])
    levels = [s for s in ui.SEVERITY_LEVELS if summary["by_severity"].get(s)]
    per_package = pd.DataFrame([{"Package": f"{f.package.name} {f.package.version}",
                                 "Severity": f.severity,
                                 "Stack": ui.SEVERITY_LEVELS.index(f.severity)} for f in findings])
    order = per_package["Package"].value_counts().index.tolist()
    chart_col, panel_col = st.columns([3, 2], gap="large")
    with chart_col:
        st.markdown("**Vulnerabilities by package**")
        columns = alt.Chart(per_package).mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3).encode(
            x=alt.X("Package:N", sort=order, title=None,
                    scale=alt.Scale(paddingInner=0.55, paddingOuter=0.3),
                    axis=alt.Axis(labelAngle=-40, labelOverlap=False, labelLimit=150)),
            y=alt.Y("count():Q", title="Vulnerabilities", axis=alt.Axis(format="d", tickMinStep=1)),
            color=alt.Color("Severity:N", scale=severity_colour_scale(levels),
                            legend=alt.Legend(orient="top", title=None)),
            order=alt.Order("Stack:Q", sort="ascending"),
            tooltip=["Package", "Severity", "count()"]).properties(height=360)
        st.altair_chart(columns)
    with panel_col:
        st.markdown("**Most severe**")
        for f in findings[:3]:
            ui.vuln_card(f)
        st.button("🚨  Show risk summary", on_click=lambda: state.update(show_risk_popup=True),
                  width="stretch")


def page_assess():
    if not state.findings:
        ui.center_note("✅", "Nothing to assess",
                       "The scan found no known vulnerabilities, so there is no risk to score.")
        nav_bar(back=2, next_page=4, next_label="Next: Patch")
        return
    scored = sum(1 for f in state.findings if f.score is not None)
    st.caption(f"{scored} of {len(state.findings)} vulnerabilities scored with our CVSS 3.1 calculator; "
               "the rest use the advisory's own rating (CVSS 4.0 only or no vector).")
    view = st.radio("View", ["📊  Risk overview", "🧮  CVSS calculator"], horizontal=True,
                    label_visibility="collapsed", key="assess_view")
    if view.endswith("Risk overview"):
        risk_overview()
    else:
        cvss_calculator()
    nav_bar(back=2, next_page=4, next_label="Next: Patch")


# ---------------------------------------------------------------------------
# Step 4 - Module 4: patch and simulate (and the report)
# ---------------------------------------------------------------------------

def run_recommendations():
    with st.status("Finding safe versions...", expanded=True) as status:
        st.write("🩹 For each vulnerable package, try the listed fixed versions and "
                 "check each one again with OSV")
        pause(0.7)

        def on_package(package, number, total):
            st.write(f"**{number}/{total} · {package.name} {package.version}**")
            pause(0.3)

        def on_check(package, version, left):
            st.write(f"  ↳ trying **{version}** … " +
                     ("✅ no known vulnerabilities" if left == 0 else f"❌ still {left} known"))
            pause(0.35)

        recs = m4.recommend_all(state.findings, get_client(), on_package=on_package, on_check=on_check)
        state.recommendations, state.comparison = recs, None
        safe = sum(1 for r in recs if r.status == "safe")
        status.update(label=f"Recommendations ready · {safe} of {len(recs)} packages fully fixed",
                      state="complete", expanded=False)
    st.toast(f"{safe} verified safe versions found", icon="🩹")


def run_simulation(editor):
    keys = {(p.ecosystem, p.name): p.key for p in state.packages}
    new_versions = {}
    for row in editor.to_dict("records"):
        key = keys.get((row["Ecosystem"], row["Package"]))
        if key and str(row["New version"]).strip():
            new_versions[key] = str(row["New version"]).strip()
    changes = sum(1 for p in state.packages if new_versions.get(p.key, p.version) != p.version)

    with st.status("Simulating the update...", expanded=True) as status:
        st.write(f"🧪 Applying **{changes}** version changes virtually; nothing is installed")
        pause(0.7)
        bar = st.progress(0.0, text="Re-scanning with OSV...")

        def progress(stage, done, total, text):
            if stage == "fetch":
                bar.progress(done / max(total, 1), text=f"Checking {done} of {total} · {text}")
                pause(0.02)

        simulated, after, errors = m4.simulate(state.packages, new_versions, get_client(),
                                               progress=progress)
        bar.progress(1.0, text="Re-scan finished")
        st.write("⚖️ Comparing before and after")
        pause(0.5)
        rows, totals = m4.compare(state.packages, state.findings, simulated, after)
        state.comparison = {"rows": rows, "totals": totals, "after": after}
        state.sim_errors = errors
        status.update(label="Simulation complete", state="complete", expanded=False)
    if not after and not errors:
        st.balloons()


def simulation_results():
    totals = state.comparison["totals"]
    ui.before_after(sum(totals["before"].values()), sum(totals["after"].values()))
    levels = [s for s in ui.SEVERITY_LEVELS if totals["before"].get(s) or totals["after"].get(s)]
    chart_data = pd.DataFrame(
        [{"Severity": s, "Scan": "Before", "Count": totals["before"].get(s, 0)} for s in levels]
        + [{"Severity": s, "Scan": "After", "Count": totals["after"].get(s, 0)} for s in levels])
    chart = alt.Chart(chart_data).mark_bar(cornerRadiusEnd=4).encode(
        x=alt.X("Severity:N", sort=levels, title=None, axis=alt.Axis(labelAngle=0)),
        xOffset=alt.XOffset("Scan:N", sort=["Before", "After"]),
        y=alt.Y("Count:Q", title="Vulnerabilities", axis=alt.Axis(format="d", tickMinStep=1)),
        color=alt.Color("Scan:N", sort=["Before", "After"],
                        scale=alt.Scale(domain=["Before", "After"], range=["#DC2626", "#A94A4A"]),
                        legend=alt.Legend(orient="top", title=None)),
        tooltip=["Scan", "Severity", "Count"]).properties(height=280)
    c1, c2 = st.columns([2, 3], gap="large")
    with c1:
        st.altair_chart(chart)
    with c2:
        show_table([{**r, "Result": "✅ fixed" if r["Vulns after"] == 0 else
                     ("⚠️ new issues" if r["New"] else "➖ some left")}
                    for r in state.comparison["rows"]], height=300)


def report_section():
    ui.section_title("📄  Report")
    summary = m1.build_summary(state.packages, state.findings)
    ui.kpis([
        (summary["packages_total"], "packages", False),
        (summary["packages_checked"], "checked", False),
        (summary["packages_vulnerable"], "vulnerable packages", False),
        (summary["vulnerabilities_total"], "vulnerabilities", True),
    ])
    d1, d2 = st.columns(2)
    d1.download_button("⬇️  Download report (CSV)", m1.findings_to_csv(state.findings),
                       file_name="vulnsim_report.csv", mime="text/csv", width="stretch")
    if state.comparison:
        d2.download_button("⬇️  Download simulation (CSV)",
                           pd.DataFrame(state.comparison["rows"]).to_csv(index=False),
                           file_name="vulnsim_simulation.csv", mime="text/csv", width="stretch")


def page_patch():
    if not state.findings:
        ui.center_note("✅", "Nothing to patch", "No known vulnerabilities were found.")
        nav_bar(back=3, extra=("↺  Start over", start_over))
        return

    if not state.recommendations:
        prompt = st.empty()                     # cleared once the search starts
        with prompt.container():
            ui.center_note("🩹", f"{len({f.package.key for f in state.findings})} packages need attention",
                           "Each recommended version is checked again with OSV before it is shown.")
            _, mid, _ = st.columns([1, 1.4, 1])
            clicked = mid.button("🩹  Find safe versions", type="primary", width="stretch", key="big_recs")
        if clicked:
            prompt.empty()
            run_recommendations()

    if state.recommendations:
        ui.section_title("Recommended versions")
        cols = st.columns(2, gap="medium")
        for n, rec in enumerate(state.recommendations):
            with cols[n % 2]:
                ui.rec_card(rec)

        ui.section_title("🧪  Simulate the update")
        st.caption("The recommended versions are filled in. Change any of them to try something "
                   "else, then run the simulation. Nothing is installed.")
        editor = st.data_editor(pd.DataFrame([{
            "Package": r.package_name, "Ecosystem": r.ecosystem,
            "Current": r.current, "New version": r.recommended or r.current,
        } for r in state.recommendations]),
            disabled=["Package", "Ecosystem", "Current"], hide_index=True, width="stretch")
        _, mid, _ = st.columns([1, 1.4, 1])
        if mid.button("🧪  Run simulation", type="primary", width="stretch", key="big_sim"):
            run_simulation(editor)

    for error in state.sim_errors:
        st.error(error, icon="🚫")
    if state.comparison:
        simulation_results()
    if state.recommendations:
        report_section()
    nav_bar(back=3, extra=("↺  Start over", start_over))


# ---------------------------------------------------------------------------
# Risk pop-up (shown once per scan when step 3 is opened)
# ---------------------------------------------------------------------------

@st.dialog("Risk summary", width="medium")
def risk_dialog():
    ui.risk_panel(state.findings, in_popup=True)
    left, right = st.columns(2)
    if left.button("🩹  Go to Patch & Simulate", type="primary", width="stretch"):
        state.page, state.furthest = 4, 4
        st.rerun()
    if right.button("Got it", width="stretch"):
        st.rerun()


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

if state.page == "welcome":
    page_welcome()
else:
    number, short, title, description = STEPS[state.page - 1]
    ui.mini_title()
    with st.container(key="pipeline"):          # stays pinned at the top while scrolling
        stepper_slot = st.empty()
    with stepper_slot.container():              # drawn now, and again at the end with the latest state
        ui.stepper(STEPS, state.page, done_steps())
    ui.step_header(number, title, description)
    {1: page_identify, 2: page_detect, 3: page_assess, 4: page_patch}[state.page]()
    with stepper_slot.container():              # drawn last, so it shows the latest progress
        ui.stepper(STEPS, state.page, done_steps())

if state.pop("show_risk_popup", False) and state.findings and state.page != "welcome":
    risk_dialog()
