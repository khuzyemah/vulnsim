"""
Look and feel for the VulnSim app: colours, CSS and small HTML building blocks.
This file only changes how things look. All the security logic is in vulnsim/.
"""

from html import escape

import streamlit as st

SEVERITY_LEVELS = ["Critical", "High", "Medium", "Low", "None", "Unknown"]
SEVERITY_BG = {
    "Critical": "#7C3AED", "High": "#DC2626", "Medium": "#EA580C",
    "Low": "#EAB308", "None": "#64748B", "Unknown": "#94A3B8",
}
SEVERITY_TEXT = {"Low": "#1a1300"}           # dark text on yellow, white elsewhere

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500&display=swap');
html, body, [class*="css"], .stMarkdown, .stText { font-family: 'Inter', system-ui, sans-serif; }
.block-container { padding-top: 2.6rem; max-width: 1280px; }
h1, h2, h3 { letter-spacing: -0.01em; color: #4A1E1E; }
code, .mono { font-family: 'JetBrains Mono', ui-monospace, monospace; }

.pipeline { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 4px 0 18px; }
.step { border-radius: 12px; padding: 12px 14px; background: #FFFCEF; border: 1px solid #EADBB4;
  transition: all .3s ease; }
.step .n { font-size: .72rem; color: #8A6A62; text-transform: uppercase; letter-spacing: .08em; }
.step .t { font-weight: 700; color: #4A1E1E; margin-top: 2px; font-size: .95rem; }
.step .s { font-size: .78rem; color: #8A6A62; margin-top: 4px; }
.step.done { background: #A94A4A; border-color: #A94A4A; }
.step.done .n, .step.done .s { color: #FBE3D6; }
.step.done .t { color: #fff; }
.step.done .s::before { content: "✓ "; }
.step.active { border: 2px solid #A94A4A; box-shadow: 0 0 0 4px rgba(169,74,74,.15);
  animation: glow 2s ease-in-out infinite; }
.step.active .s { color: #7E3434; font-weight: 600; }
@keyframes glow { 50% { box-shadow: 0 0 0 8px rgba(169,74,74,.06); } }

.cards { display: grid; gap: 10px; margin: 6px 0 14px; }
.card { border-radius: 14px; padding: 14px 16px; background: #FFFCEF; border: 1px solid #EADBB4;
  box-shadow: 0 2px 8px rgba(16,32,90,.05); }
.card .label { font-size: .78rem; color: #8A6A62; text-transform: uppercase; letter-spacing: .06em; }
.card .value { font-size: 2rem; font-weight: 800; color: #4A1E1E; line-height: 1.15; margin-top: 2px; }
.card .sub { font-size: .8rem; color: #8A6A62; }

.badge { display:inline-block; padding: 3px 10px; border-radius: 999px; font-size: .74rem; font-weight: 700;
  letter-spacing: .03em; }
.pill { display:inline-block; padding: 2px 9px; border-radius: 8px; font-size: .78rem; margin: 2px 4px 2px 0;
  background: #FBEDC4; color: #6E2B2B; border: 1px solid #EADBB4; }
.pill.ok { background: #E7F6EC; color: #166534; border-color: #A7DDB8; }
.pill.bad { background: #FDECEC; color: #991B1B; border-color: #F5B5B5; }

.vcard { border-radius: 14px; padding: 14px 16px 12px; margin: 10px 0 4px; background: #FFFCEF;
  border: 1px solid #EADBB4; border-left-width: 5px; box-shadow: 0 2px 8px rgba(16,32,90,.05); }
.vcard .top { display:flex; align-items:center; gap:10px; flex-wrap: wrap; }
.vcard .id { font-family: 'JetBrains Mono', monospace; color:#4A1E1E; font-size: .9rem; font-weight: 600; }
.vcard .pkg { color:#8A6A62; font-size: .85rem; }
.vcard .sum { color:#4B2A2A; margin-top: 8px; font-size: .95rem; }
.score { margin-left:auto; font-weight: 800; font-size: 1.25rem; color:#4A1E1E; }
.score small { font-weight: 500; font-size: .72rem; color:#8A6A62; margin-left: 4px; }

.bar { height: 10px; border-radius: 999px; background: #FBEDC4; overflow: hidden; }
.bar > div { height: 100%; border-radius: 999px; }

.bigscore { border-radius: 18px; padding: 22px; text-align:center; box-shadow: 0 10px 30px rgba(16,32,90,.18); }
.bigscore .num { font-size: 4.2rem; font-weight: 800; color:#fff; line-height:1; }
.bigscore .lvl { font-size: 1.1rem; font-weight: 700; margin-top: 6px; color: #fff; }
.bigscore .vec { font-family: 'JetBrains Mono', monospace; font-size: .8rem; color: #fff; margin-top: 10px;
  word-break: break-all; opacity: .92; }

.rec { border-radius: 14px; padding: 14px 16px; background: #FFFCEF; border: 1px solid #EADBB4;
  margin-bottom: 10px; box-shadow: 0 2px 8px rgba(16,32,90,.05); }
.rec .name { font-weight: 700; color: #4A1E1E; }
.rec .move { font-family: 'JetBrains Mono', monospace; font-size: 1.05rem; margin: 6px 0; color:#4B2A2A; }
.rec .move b { color: #7E3434; }
.rec .msg { color:#8A6A62; font-size: .82rem; margin-top: 6px; }

.ba { display:flex; align-items:center; justify-content:center; gap: 28px; padding: 18px; border-radius: 16px;
  background: linear-gradient(135deg, #FFF9E6, #fff); border: 1px solid #EADBB4; margin-bottom: 12px; }
.ba .n { font-size: 3.2rem; font-weight: 800; line-height: 1; }
.ba .l { color:#8A6A62; font-size: .8rem; text-transform: uppercase; letter-spacing: .06em; text-align:center; }
.ba .arrow { font-size: 2rem; color:#A94A4A; }

.side-sub { color: #F7DCCB; font-size: .8rem; margin-top: 2px; }
.side-title { color: #fff; font-weight: 700; font-size: .78rem; text-transform: uppercase;
  letter-spacing: .08em; margin: 6px 0 8px; opacity: .9; }
.side-status { display:flex; align-items:center; gap:8px; padding: 8px 12px; border-radius: 10px;
  background: rgba(255,255,255,.14); color:#fff; font-size: .85rem; margin: 4px 0 6px; }
.dot { width: 9px; height: 9px; border-radius: 50%; display:inline-block; }
.side-stats { display:grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.side-stat { background: rgba(255,255,255,.12); border: 1px solid rgba(255,255,255,.22); border-radius: 12px;
  padding: 10px 12px; }
.side-stat .v { font-size: 1.45rem; font-weight: 800; color: #fff; line-height: 1.1; }
.side-stat .k { font-size: .72rem; color: #F7DCCB; }
.scale-row { display:flex; align-items:center; justify-content:space-between; padding: 6px 10px; margin-bottom: 6px;
  border-radius: 9px; background: #FFFCEF; font-size: .82rem; color:#4A1E1E; }
.scale-row b { font-weight: 700; }
.scale-row .rng { font-family: 'JetBrains Mono', monospace; font-size: .76rem; color:#7A4A40; }
.side-foot { color:#F7DCCB; font-size: .74rem; line-height: 1.5; }

.stTabs [data-baseweb="tab-list"] { gap: 6px; }
.stTabs [data-baseweb="tab"] { padding: 10px 16px; border-radius: 10px 10px 0 0; font-weight: 600; }

.app-title { display:flex; align-items:center; justify-content:center; gap: 14px; margin: 0 0 14px; }
.app-title .icon { font-size: 4.2rem; line-height: 1; }
.app-title .name { font-size: 4rem; font-weight: 800; letter-spacing: -0.02em; color: #4A1E1E; line-height: 1; }

.st-key-pipeline, [data-testid="stLayoutWrapper"]:has(> .st-key-pipeline) {
  position: sticky; top: 3.75rem; z-index: 990; background: #FFF6DA; padding: 6px 0 2px; }
.st-key-pipeline .pipeline { margin: 0 0 8px; }
header[data-testid="stHeader"] { background: #FFF6DA !important; }

.side-brand { font-size: 1.05rem; font-weight: 800; color: #fff; line-height: 1.3; }
.side-about { color: #F7DCCB; font-size: .85rem; line-height: 1.5; margin: 8px 0 10px; }
.side-tags { display:flex; flex-direction: column; gap: 6px; }
.side-tag { display:inline-block; padding: 6px 10px; border-radius: 9px; font-size: .8rem; color:#fff;
  background: rgba(255,255,255,.12); border: 1px solid rgba(255,255,255,.25); }

.risk { border-radius: 16px; padding: 18px 18px 14px; margin-top: 30px; border: 1px solid; }
.risk.urgent { background: #FDECEC; border-color: #F1A9A9; border-left: 6px solid #B91C1C; }
.risk.warn { background: #FFF1E2; border-color: #F5C89A; border-left: 6px solid #EA580C; }
.risk.ok { background: #EAF6EC; border-color: #A9D8B3; border-left: 6px solid #15803D; }
.risk-head { display:flex; align-items:center; gap: 8px; font-size: 1.25rem; font-weight: 800; color: #3A1B1B; }
.risk.urgent .risk-head { color: #991B1B; }
.risk.urgent .risk-icon { animation: pulse 1.6s ease-in-out infinite; display:inline-block; }
@keyframes pulse { 50% { transform: scale(1.18); } }
.risk-msg { color: #4B2A2A; font-size: .9rem; margin: 6px 0 12px; line-height: 1.45; }
.risk-counts { display:grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 12px; }
.risk-count { background: rgba(255,255,255,.7); border-radius: 10px; padding: 8px 10px; text-align:center; }
.risk-count .v { font-size: 1.5rem; font-weight: 800; color: #3A1B1B; line-height: 1.1; }
.risk-count .k { font-size: .72rem; color: #7A5A50; text-transform: uppercase; letter-spacing: .05em; }
.risk-sub { font-size: .72rem; color: #7A5A50; text-transform: uppercase; letter-spacing: .06em; margin: 4px 0 6px; }
.risk-item { display:flex; align-items:center; gap: 8px; background: rgba(255,255,255,.75); border-radius: 9px;
  padding: 6px 8px; margin-bottom: 6px; font-size: .82rem; }
.risk-item .rid { font-family: 'JetBrains Mono', monospace; font-weight: 600; color: #3A1B1B; }
.risk-item .rpkg { color: #7A5A50; }
.risk-item .rscore { margin-left: auto; font-weight: 800; color: #3A1B1B; }
.risk-next { font-size: .82rem; color: #4B2A2A; margin-top: 10px; }
.risk.popup { margin-top: 0; margin-bottom: 8px; }

[data-testid="stSidebarUserContent"] { padding-top: 0.2rem; padding-bottom: 0.6rem; }
[data-testid="stSidebarHeader"] { height: 2.4rem; min-height: 2.4rem; padding-top: 0.5rem; padding-bottom: 0; margin-bottom: 0; }
[data-testid="stSidebar"] [data-testid="stVerticalBlock"] { gap: 0.55rem; }
[data-testid="stSidebar"] hr { margin: 0.35rem 0; }
.side-tags { flex-direction: row !important; flex-wrap: wrap; }
.side-tag { padding: 4px 9px !important; font-size: .74rem !important; }
.scale-row { padding: 4px 10px !important; margin-bottom: 4px !important; }
@media (min-height: 680px) { [data-testid="stSidebarContent"] { overflow: hidden !important; } }

/* ---------- guided step-by-step layout ---------- */
html { font-size: 17px; }
@keyframes fadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }
@keyframes floaty { 50% { transform: translateY(-8px); } }
.card, .vcard, .rec, .ba, .modcard, .kpi { animation: fadeUp .5s ease both; }

.welcome { text-align: center; padding: 3vh 0 1.5vh; }
.welcome .shield { font-size: 6.5rem; line-height: 1; display: inline-block; animation: floaty 3.5s ease-in-out infinite; }
.welcome h1 { font-size: 6.2rem; font-weight: 800; letter-spacing: -0.03em; color: #4A1E1E; margin: 4px 0 0; line-height: 1; }
.welcome .tag { font-size: 1.45rem; color: #A94A4A; font-weight: 600; margin-top: 10px; }
.welcome .desc { max-width: 760px; margin: 14px auto 0; font-size: 1.08rem; color: #5B3A33; line-height: 1.6; }

.modstrip { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 26px 0 6px; }
.modcard { background: #FFFCEF; border: 1px solid #EADBB4; border-radius: 18px; padding: 18px 18px 16px;
  box-shadow: 0 6px 18px rgba(126,52,52,.08); }
.modcard .num { width: 40px; height: 40px; border-radius: 12px; background: #A94A4A; color: #fff; font-weight: 800;
  display: flex; align-items: center; justify-content: center; font-size: 1.1rem; }
.modcard .nm { font-weight: 700; color: #4A1E1E; font-size: 1.08rem; margin-top: 12px; }
.modcard .ds { color: #7A5A50; font-size: .88rem; margin-top: 4px; line-height: 1.45; }
.modcard .who { color: #A94A4A; font-size: .82rem; font-weight: 600; margin-top: 10px; }

.mini-title { text-align: center; margin: 0 0 6px; }
.mini-title span { font-size: 2.2rem; font-weight: 800; color: #4A1E1E; letter-spacing: -0.02em; }

.stepper { display: flex; align-items: flex-start; justify-content: space-between; margin: 6px 0 10px; padding: 0 2%; }
.snode { flex: 0 0 auto; display: flex; flex-direction: column; align-items: center; width: 150px; text-align: center; }
.snode .dot { width: 44px; height: 44px; border-radius: 50%; display: flex; align-items: center; justify-content: center;
  font-weight: 800; font-size: 1.05rem; border: 2px solid #EADBB4; background: #FFFCEF; color: #8A6A62; transition: all .3s; }
.snode .lb { margin-top: 6px; font-weight: 700; font-size: .92rem; color: #8A6A62; }
.snode .pr { font-size: .74rem; color: #A08A80; }
.snode.done .dot { background: #A94A4A; border-color: #A94A4A; color: #fff; }
.snode.done .lb { color: #4A1E1E; }
.snode.active .dot { background: #fff; border-color: #A94A4A; color: #A94A4A; box-shadow: 0 0 0 6px rgba(169,74,74,.15);
  animation: glow 2s ease-in-out infinite; }
.snode.active .lb { color: #A94A4A; }
.sline { flex: 1 1 auto; height: 3px; border-radius: 3px; background: #EADBB4; margin-top: 21px; }
.sline.done { background: #A94A4A; }

.step-head { display: flex; align-items: center; gap: 18px; margin: 10px 0 18px; padding: 18px 22px; border-radius: 20px;
  background: linear-gradient(120deg, #A94A4A, #C46A5E); color: #fff; box-shadow: 0 10px 26px rgba(126,52,52,.22);
  animation: fadeUp .45s ease both; }
.step-head .big { width: 64px; height: 64px; border-radius: 18px; background: rgba(255,255,255,.18);
  display: flex; align-items: center; justify-content: center; font-size: 2rem; font-weight: 800; flex: 0 0 auto; }
.step-head .t { font-size: 1.85rem; font-weight: 800; line-height: 1.15; }
.step-head .d { font-size: 1rem; color: #FBE3D6; margin-top: 4px; }
.step-head .who { margin-left: auto; text-align: right; font-size: .8rem; color: #FBE3D6; line-height: 1.4; flex: 0 0 auto; }
.step-head .who b { display: block; color: #fff; font-size: 1rem; }

.kpis { display: grid; gap: 14px; margin: 4px 0 18px; }
.kpi { background: #FFFCEF; border: 1px solid #EADBB4; border-radius: 18px; padding: 18px 20px; text-align: center;
  box-shadow: 0 6px 18px rgba(126,52,52,.07); }
.kpi .v { font-size: 2.7rem; font-weight: 800; color: #4A1E1E; line-height: 1.05; }
.kpi .k { font-size: .82rem; color: #8A6A62; text-transform: uppercase; letter-spacing: .07em; margin-top: 6px; }
.kpi.hl { background: linear-gradient(135deg, #A94A4A, #C46A5E); border-color: #A94A4A; }
.kpi.hl .v, .kpi.hl .k { color: #fff; }

.center-note { text-align: center; padding: 34px 20px 10px; }
.center-note .ic { font-size: 3.4rem; line-height: 1; }
.center-note .h { font-size: 1.6rem; font-weight: 800; color: #4A1E1E; margin-top: 10px; }
.center-note .p { color: #7A5A50; font-size: 1.02rem; margin-top: 6px; }

.section-title { font-size: 1.25rem; font-weight: 800; color: #4A1E1E; margin: 22px 0 8px; }

.stButton button { border-radius: 12px; font-weight: 600; }
.st-key-bigbtn button, .st-key-big_demo button, .st-key-big_scan button, .st-key-big_recs button,
.st-key-big_sim button, .st-key-big_own button {
  font-size: 1.2rem; padding: 0.9rem 1.6rem; border-radius: 14px; min-height: 3.4rem; }
.st-key-navbar { border-top: 1px solid #EADBB4; padding-top: 16px; margin-top: 26px; }
.st-key-navbar .stButton button { font-size: 1.08rem; min-height: 3rem; }
.navpos { text-align: center; color: #8A6A62; font-weight: 600; padding-top: 10px; }

.xgrid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin: 4px 0 10px; }
.xbox { background: #FFFCEF; border: 1px solid #EADBB4; border-radius: 14px; padding: 14px 16px; }
.xbox .xh { font-weight: 800; color: #4A1E1E; font-size: .98rem; margin-bottom: 6px; }
.xbox .xp { color: #3B2420; font-size: .93rem; line-height: 1.55; }
.xbox .xp + .xp { margin-top: 8px; }
.xbox.quote { background: #fff; border-left: 4px solid #A94A4A; }
.xbox.quote .xp { color: #5B3A33; font-style: italic; }
</style>
"""


def html(markup: str):
    """Render HTML. Lines are joined first, so Markdown can't turn indents into code blocks."""
    st.markdown(" ".join(line.strip() for line in markup.splitlines() if line.strip()),
                unsafe_allow_html=True)


def apply_style():
    st.markdown(CSS, unsafe_allow_html=True)


def badge(severity: str) -> str:
    bg = SEVERITY_BG.get(severity, "#475569")
    fg = SEVERITY_TEXT.get(severity, "#ffffff")
    return f'<span class="badge" style="background:{bg};color:{fg}">{escape(severity.upper())}</span>'


def title():
    html('<div class="app-title"><span class="icon">🛡️</span><span class="name">VulnSim</span></div>')


def pipeline(steps):
    """steps: list of (number, title, status_text, state) where state is done / active / todo."""
    parts = []
    for number, title, text, state in steps:
        parts.append(f'<div class="step {state}"><div class="n">Module {number}</div>'
                     f'<div class="t">{escape(title)}</div><div class="s">{escape(text)}</div></div>')
    html('<div class="pipeline">' + "".join(parts) + "</div>")


def stat_cards(items, columns=4):
    """items: list of (label, value, sub, accent_colour or None)."""
    parts = []
    for label, value, sub, accent in items:
        border = f"border-top: 4px solid {accent};" if accent else ""
        parts.append(f'<div class="card" style="{border}"><div class="label">{escape(label)}</div>'
                     f'<div class="value">{escape(str(value))}</div><div class="sub">{escape(sub)}</div></div>')
    html(f'<div class="cards" style="grid-template-columns: repeat({columns}, 1fr)">'
         + "".join(parts) + "</div>")


def severity_cards(counts):
    levels = ["Critical", "High", "Medium", "Low", "Unknown"]
    stat_cards([(lvl, counts.get(lvl, 0), "vulnerabilities", SEVERITY_BG[lvl]) for lvl in levels],
               columns=len(levels))


def score_bar(score, colour):
    width = 0 if score is None else max(2, score * 10)
    return f'<div class="bar"><div style="width:{width}%;background:{colour}"></div></div>'


def vuln_card(finding):
    v, p = finding.vulnerability, finding.package
    colour = SEVERITY_BG.get(finding.severity, "#475569")
    score = (f'<span class="score">{finding.score}<small>/ 10</small></span>' if finding.score is not None
             else '<span class="score"><small>advisory rating</small></span>')
    where = "indirect dependency" if not p.direct else p.source
    html(f"""
    <div class="vcard" style="border-left-color:{colour}">
      <div class="top">{badge(finding.severity)}<span class="id">{escape(v.id)}</span>
        <span class="pkg">in <b>{escape(p.name)}</b> {escape(p.version or '')} · {escape(p.ecosystem)}
        · {escape(where)}</span>{score}</div>
      <div class="sum">{escape(v.summary)}</div>
      <div style="margin-top:10px">{score_bar(finding.score, colour)}</div>
    </div>""")


def big_score(score, severity, vector):
    colour = SEVERITY_BG.get(severity, "#94A3B8")
    html(f"""
    <div class="bigscore" style="background: linear-gradient(160deg, {colour}, #7E3434 95%);">
      <div class="num">{score}</div>
      <div class="lvl">{escape(severity.upper())}</div>
      <div class="vec">{escape(vector)}</div>
    </div>""")


def rec_card(rec):
    styles = {
        "safe": ("Verified safe", "#16A34A"), "partial": ("Partly fixed", "#EA580C"),
        "no fix": ("No fix yet", "#DC2626"), "not supported": ("Not supported", "#64748B"),
        "error": ("Check failed", "#DC2626"),
    }
    label, colour = styles.get(rec.status, (rec.status, "#64748b"))
    trail = "".join(
        f'<span class="pill {"ok" if left == 0 else "bad"}">{escape(v)} '
        f'{"✓ clean" if left == 0 else f"✗ {left} left"}</span>' for v, left in rec.checked)
    move = (f'{escape(rec.current)} → <b>{escape(rec.recommended)}</b>' if rec.recommended
            else f'{escape(rec.current)} → <span style="color:#DC2626">no safe version</span>')
    html(f"""
    <div class="rec" style="border-left: 5px solid {colour}">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <span class="name">{escape(rec.package_name)} <span class="pkg" style="color:#8A6A62;font-weight:400">
        · {escape(rec.ecosystem)}</span></span>
        <span class="badge" style="background:{colour};color:#fff">{escape(label)}</span></div>
      <div class="move">{move}</div>
      <div>{trail or '<span class="pill">no versions re-checked</span>'}</div>
      <div class="msg">{escape(rec.message)}</div>
    </div>""")


def before_after(before, after):
    change = before - after
    pct = f"{round(100 * change / before)}% fewer" if before else ""
    colour = "#16A34A" if after < before else ("#DC2626" if after > before else "#A94A4A")
    html(f"""
    <div class="ba">
      <div><div class="n" style="color:#DC2626">{before}</div><div class="l">before</div></div>
      <div class="arrow">➜</div>
      <div><div class="n" style="color:{colour}">{after}</div><div class="l">after</div></div>
      <div><div class="n" style="color:{colour};font-size:1.6rem">{escape(pct)}</div>
        <div class="l">known vulnerabilities</div></div>
    </div>""")


def sidebar_about():
    html("""
    <div class="side-brand">Software Vulnerability Assessment Simulator</div>
    <div class="side-about">Find known vulnerabilities in your dependencies, measure the risk,
       and test updates before installing anything.</div>
    <div class="side-tags">
      <span class="side-tag">📦 Python &amp; JavaScript projects</span>
      <span class="side-tag">🌐 Live data from OSV.dev</span>
      <span class="side-tag">🧮 Our own CVSS 3.1 calculator</span>
      <span class="side-tag">🩹 Verified patch recommendations</span>
    </div>""")


def sidebar_title(text):
    html(f'<div class="side-title">{escape(text)}</div>')


def sidebar_status(online, detail):
    colour = "#4ADE80" if online else "#FBBF24"
    html(f'<div class="side-status"><span class="dot" style="background:{colour}"></span>'
         f'{escape(detail)}</div>')


def sidebar_stats(items):
    """items: list of (value, label)."""
    cells = "".join(f'<div class="side-stat"><div class="v">{escape(str(v))}</div>'
                    f'<div class="k">{escape(k)}</div></div>' for v, k in items)
    html(f'<div class="side-stats">{cells}</div>')


def severity_scale():
    rows = [("Critical", "9.0 – 10.0"), ("High", "7.0 – 8.9"), ("Medium", "4.0 – 6.9"),
            ("Low", "0.1 – 3.9"), ("None", "0.0")]
    html("".join(f'<div class="scale-row"><span>{badge(level)}</span>'
                 f'<span class="rng">{rng}</span></div>' for level, rng in rows))


def sidebar_footer(text):
    html(f'<div class="side-foot">{text}</div>')


URGENT_HIGH_COUNT = 5     # this many High findings (with no Critical) still counts as urgent


def risk_panel(findings, in_popup=False):
    """How urgent the situation is, and what to do next (shown as a pop-up or next to the chart)."""
    critical = [f for f in findings if f.severity == "Critical"]
    high = [f for f in findings if f.severity == "High"]
    serious = critical + high

    if critical or len(high) >= URGENT_HIGH_COUNT:
        tone, icon, heading = "urgent", "🚨", "Urgent action required"
        packages = sorted({f.package.name for f in serious})
        message = (f"{len(critical)} critical and {len(high)} high-severity vulnerabilities affect "
                   f"{len(packages)} package{'s' if len(packages) != 1 else ''}. "
                   "Attackers could exploit these, so update them first.")
    elif high:
        tone, icon, heading = "warn", "⚠️", "Action recommended"
        message = (f"{len(high)} high-severity vulnerabilit{'y' if len(high) == 1 else 'ies'} found. "
                   "Plan these updates soon.")
    else:
        tone, icon, heading = "ok", "✅", "No critical or high risks"
        message = (f"Only {len(findings)} medium or low-severity issue{'s' if len(findings) != 1 else ''}. "
                   "Nothing urgent: update during normal maintenance.")

    top = serious[:3] if serious else findings[:3]
    rows = "".join(
        f'<div class="risk-item">{badge(f.severity)}<span class="rid">{escape(f.vulnerability.id)}</span>'
        f'<span class="rpkg">{escape(f.package.name)} {escape(f.package.version or "")}</span>'
        f'<span class="rscore">{f.score if f.score is not None else "–"}</span></div>' for f in top)
    counts = "".join(
        f'<div class="risk-count"><div class="v">{n}</div><div class="k">{label}</div></div>'
        for n, label in ((len(critical), "critical"), (len(high), "high"),
                         (len(findings) - len(serious), "medium / low")))
    next_step = ("" if in_popup else
                 '<div class="risk-next">Next step: open <b>🩹 Patch &amp; Simulate</b> and press '
                 '<b>Find safe versions</b>.</div>')
    html(f"""
    <div class="risk {tone}{' popup' if in_popup else ''}">
      <div class="risk-head"><span class="risk-icon">{icon}</span>{escape(heading)}</div>
      <div class="risk-msg">{escape(message)}</div>
      <div class="risk-counts">{counts}</div>
      <div class="risk-sub">{"Most urgent" if serious else "Top findings"}</div>
      {rows}
      {next_step}
    </div>""")



# ---------------------------------------------------------------------------
# Guided step-by-step layout
# ---------------------------------------------------------------------------

def welcome_hero():
    html("""
    <div class="welcome">
      <div class="shield">🛡️</div>
      <h1>VulnSim</h1>
      <div class="tag">Software Vulnerability Assessment Simulator</div>
      <div class="desc">Find known vulnerabilities in a project's dependencies, measure how serious
        they are, and test safe updates before installing anything.</div>
    </div>""")


def module_strip(steps):
    cards = "".join(
        f'<div class="modcard" style="animation-delay:{0.1 * i:.1f}s"><div class="num">{n}</div>'
        f'<div class="nm">{escape(name)}</div><div class="ds">{escape(desc)}</div></div>'
        for i, (n, short, name, desc) in enumerate(steps))
    html(f'<div class="modstrip">{cards}</div>')


def mini_title():
    html('<div class="mini-title"><span>🛡️ VulnSim</span></div>')


def stepper(steps, current, done):
    """steps: list of (n, short, title, description).
    current: the step on screen; done: set of finished step numbers."""
    parts = []
    for i, (n, short, _title, _desc) in enumerate(steps):
        state = "active" if n == current else ("done" if n in done else "todo")
        mark = "✓" if state == "done" else str(n)
        parts.append(f'<div class="snode {state}"><div class="dot">{mark}</div>'
                     f'<div class="lb">{escape(short)}</div></div>')
        if i < len(steps) - 1:
            parts.append(f'<div class="sline {"done" if n in done else ""}"></div>')
    html(f'<div class="stepper">{"".join(parts)}</div>')


def step_header(n, name, desc):
    html(f"""
    <div class="step-head">
      <div class="big">{n}</div>
      <div><div class="t">{escape(name)}</div><div class="d">{escape(desc)}</div></div>
      <div class="who">Module<b>{n} of 4</b></div>
    </div>""")


def kpis(items):
    """items: list of (value, label, highlight)."""
    cells = "".join(
        f'<div class="kpi{" hl" if hl else ""}" style="animation-delay:{0.08 * i:.2f}s">'
        f'<div class="v">{escape(str(v))}</div><div class="k">{escape(k)}</div></div>'
        for i, (v, k, hl) in enumerate(items))
    html(f'<div class="kpis" style="grid-template-columns: repeat({len(items)}, 1fr)">{cells}</div>')


def center_note(icon, heading, text):
    html(f'<div class="center-note"><div class="ic">{icon}</div><div class="h">{escape(heading)}</div>'
         f'<div class="p">{escape(text)}</div></div>')


def section_title(text):
    html(f'<div class="section-title">{escape(text)}</div>')


def explain_panel(explanation, excerpt, advisory_url):
    """Four boxes: what it is, how it's exploited, what it can do, what the advisory says."""
    def para(text):
        return f'<div class="xp">{escape(text)}</div>' if text else ""
    quote = (para(excerpt) + f'<div class="xp" style="font-style:normal"><a href="{escape(advisory_url)}" '
             f'target="_blank">Read the full advisory →</a></div>') if excerpt else \
        para("The advisory has no longer description. Use the links below for details.")
    html(f"""
    <div class="xgrid">
      <div class="xbox"><div class="xh">🧬 What it is</div>{para(explanation.get("what", ""))}</div>
      <div class="xbox"><div class="xh">🎯 How an attacker exploits it</div>
        {para(explanation.get("attack", ""))}{para(explanation.get("how", ""))}</div>
      <div class="xbox"><div class="xh">💥 What it can do</div>
        {para(explanation.get("impact", ""))}{para(explanation.get("consequence", ""))}</div>
      <div class="xbox quote"><div class="xh">📄 What the advisory says</div>{quote}</div>
    </div>""")
