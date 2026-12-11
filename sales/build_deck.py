"""Build the Assay client presentation (16:9, light brand system)."""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "sales" / "assets"
OUT = ROOT / "sales" / "Assay_Product_Overview.pptx"

NAVY = RGBColor(0x0B, 0x1F, 0x3A)
BLUE = RGBColor(0x25, 0x63, 0xEB)
TEAL = RGBColor(0x0D, 0x94, 0x88)
INK = RGBColor(0x0F, 0x17, 0x2A)
MUTED = RGBColor(0x64, 0x74, 0x8B)
FAINT = RGBColor(0x94, 0xA3, 0xB8)
LIGHT = RGBColor(0xF5, 0xF7, 0xFB)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
BORDER = RGBColor(0xE5, 0xE9, 0xF0)
PALE_BLUE = RGBColor(0xEF, 0xF6, 0xFF)
PALE_TEAL = RGBColor(0xF0, 0xFD, 0xFA)
AMBER = RGBColor(0xFF, 0xFB, 0xEB)
CRIT = RGBColor(0xDC, 0x26, 0x26)

FONT = "Calibri"
FONT_LIGHT = "Calibri Light"
W, H = 13.333, 7.5

prs = Presentation()
prs.slide_width = Inches(W)
prs.slide_height = Inches(H)
blank = prs.slide_layouts[6]


def set_bg(slide, color):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def text(slide, value, x, y, w, h, *, size=14, color=INK, bold=False, font=FONT,
         align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, spacing=1.0, italic=False):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = 0
    tf.margin_right = 0
    tf.margin_top = 0
    tf.margin_bottom = 0
    tf.vertical_anchor = anchor
    p = tf.paragraphs[0]
    p.alignment = align
    p.line_spacing = spacing
    run = p.add_run()
    run.text = value
    run.font.name = font
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    run.font.color.rgb = color
    return box


def rich_text(slide, parts, x, y, w, h, *, size=14, align=PP_ALIGN.LEFT, spacing=1.0,
              anchor=MSO_ANCHOR.TOP):
    """parts: list of (text, color, bold, size_override)."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = 0
    tf.margin_right = 0
    tf.margin_top = 0
    tf.margin_bottom = 0
    tf.vertical_anchor = anchor
    p = tf.paragraphs[0]
    p.alignment = align
    p.line_spacing = spacing
    for item in parts:
        value, color, bold = item[0], item[1], item[2]
        size_override = item[3] if len(item) > 3 else size
        run = p.add_run()
        run.text = value
        run.font.name = FONT
        run.font.size = Pt(size_override)
        run.font.bold = bold
        run.font.color.rgb = color
    return box


def rounded(slide, x, y, w, h, *, fill=WHITE, line=BORDER, radius=0.12, line_width=1.0,
            shape=MSO_SHAPE.ROUNDED_RECTANGLE):
    shp = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    shp.line.color.rgb = line
    shp.line.width = Pt(line_width)
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        shp.adjustments[0] = radius
    shp.shadow.inherit = False
    return shp


def header(slide, kicker, title, subtitle="", *, dark=False):
    set_bg(slide, NAVY if dark else LIGHT)
    accent = TEAL if dark else BLUE
    text(slide, kicker.upper(), 0.7, 0.5, 11.5, 0.25, size=9.5, color=accent, bold=True)
    text(slide, title, 0.7, 0.78, 12.0, 0.65, size=28, color=WHITE if dark else NAVY, bold=True, font=FONT_LIGHT)
    if subtitle:
        text(slide, subtitle, 0.7, 1.44, 11.8, 0.45, size=12.5, color=RGBColor(0xCB,0xD5,0xE1) if dark else MUTED, spacing=1.05)


def footer(slide, number, *, dark=False):
    color = RGBColor(0x8F,0xA3,0xBF) if dark else FAINT
    text(slide, "Assay  ·  Confidential  ·  December 2026", 0.7, 7.12, 6.0, 0.22, size=8, color=color)
    text(slide, f"{number:02d}", 12.35, 7.12, 0.3, 0.22, size=8, color=color, align=PP_ALIGN.RIGHT)


def add_logo(slide, x=0.7, y=0.35, size=0.46, dark=False):
    if dark:
        card = rounded(slide, x - 0.06, y - 0.06, size + 0.12, size + 0.12, fill=WHITE, line=WHITE, radius=0.2)
    slide.shapes.add_picture(str(ASSETS / "assay-logo.png"), Inches(x), Inches(y), height=Inches(size))
    text(slide, "ASSAY", x + size + 0.12, y + 0.03, 1.5, 0.2, size=10, color=WHITE if dark else NAVY, bold=True)
    text(slide, "Vulnerability assessment", x + size + 0.12, y + 0.21, 2.1, 0.16,
         size=6.5, color=RGBColor(0xBF,0xCF,0xE2) if dark else FAINT)


def card(slide, x, y, w, h, title, body, *, accent=BLUE, fill=WHITE, icon_text=None, title_size=12.5, body_size=9.5):
    rounded(slide, x, y, w, h, fill=fill, line=BORDER, radius=0.08)
    bar = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(0.055), Inches(h))
    bar.fill.solid(); bar.fill.fore_color.rgb = accent; bar.line.fill.background(); bar.shadow.inherit = False
    if icon_text:
        text(slide, icon_text, x + 0.2, y + 0.18, 0.35, 0.3, size=14, color=accent, bold=True)
        text(slide, title, x + 0.55, y + 0.18, w - 0.7, 0.28, size=title_size, color=NAVY, bold=True)
    else:
        text(slide, title, x + 0.22, y + 0.18, w - 0.4, 0.28, size=title_size, color=NAVY, bold=True)
    text(slide, body, x + 0.22, y + 0.56, w - 0.42, h - 0.66, size=body_size, color=MUTED, spacing=1.04)


def bullets(slide, items, x, y, w, h, *, size=12, color=INK, spacing=1.15):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = 0; tf.margin_right = 0; tf.margin_top = 0; tf.margin_bottom = 0
    for idx, item in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(5)
        p.line_spacing = spacing
        run = p.add_run(); run.text = "—  "; run.font.color.rgb = TEAL; run.font.size = Pt(size)
        run2 = p.add_run(); run2.text = item; run2.font.name = FONT; run2.font.size = Pt(size)
        run2.font.color.rgb = color


def picture_frame(slide, path, x, y, w, h, *, border=BORDER):
    rounded(slide, x - 0.04, y - 0.04, w + 0.08, h + 0.08, fill=WHITE, line=border, radius=0.04)
    slide.shapes.add_picture(str(path), Inches(x), Inches(y), width=Inches(w), height=Inches(h))


def stat(slide, x, y, w, value, label, sub, *, accent=BLUE):
    rounded(slide, x, y, w, 1.45, fill=WHITE, line=BORDER, radius=0.07)
    bar = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(0.05), Inches(1.45))
    bar.fill.solid(); bar.fill.fore_color.rgb = accent; bar.line.fill.background(); bar.shadow.inherit = False
    text(slide, label, x + 0.2, y + 0.16, w - 0.35, 0.22, size=8.6, color=MUTED, bold=True)
    text(slide, value, x + 0.2, y + 0.4, w - 0.35, 0.5, size=25, color=NAVY, bold=True, font=FONT_LIGHT)
    text(slide, sub, x + 0.2, y + 0.98, w - 0.35, 0.38, size=8.0, color=MUTED, spacing=1.0)


def notes(slide, value):
    slide.notes_slide.notes_text_frame.text = value


# ------------------------------------------------------------------ 1 cover
s = prs.slides.add_slide(blank)
set_bg(s, NAVY)
# geometric accent
shp = s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(10.9), Inches(-1.2), Inches(4.2), Inches(4.2))
shp.fill.solid(); shp.fill.fore_color.rgb = RGBColor(0x11,0x2A,0x4A); shp.line.fill.background(); shp.shadow.inherit = False
shp2 = s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(11.9), Inches(5.7), Inches(2.4), Inches(2.4))
shp2.fill.solid(); shp2.fill.fore_color.rgb = RGBColor(0x0D,0x3A,0x44); shp2.line.fill.background(); shp2.shadow.inherit = False
add_logo(s, 0.75, 0.7, 0.62, dark=True)
text(s, "Continuous vulnerability\nmanagement, without\nper-host limits.", 0.75, 2.05, 8.6, 1.95,
     size=40, color=WHITE, bold=True, font=FONT_LIGHT, spacing=0.95)
text(s, "Assay is a self-hosted assessment and remediation platform for infrastructure and web estates — unlimited hosts, one transparent subscription.",
     0.78, 4.2, 7.9, 0.82, size=13.5, color=RGBColor(0xC9,0xD6,0xE5), spacing=1.15)
text(s, "Capabilities, SLA and commercial overview  ·  December 2026", 0.78, 5.35, 7.4, 0.3,
     size=10, color=RGBColor(0x7F,0xD8,0xCF), bold=True)
for i, (label, value) in enumerate([("Host limit", "Unlimited"), ("Licence", "One subscription"), ("Deployment", "Self-hosted")]):
    x = 0.78 + i * 2.15
    text(s, value, x, 6.15, 1.9, 0.34, size=14, color=WHITE, bold=True)
    text(s, label, x, 6.48, 1.9, 0.22, size=8.5, color=RGBColor(0x8F,0xA3,0xBF))
notes(s, "Opening: Assay is a complete vulnerability assessment and management platform. Lead with the commercial model: unlimited hosts, one subscription, self-hosted data control. Do not open with tooling.")

# ------------------------------------------------------- 2 the operational gap
s = prs.slides.add_slide(blank)
header(s, "The operational gap", "The constraint is pricing and process, not scan coverage.",
       "Security teams do not need another scan engine. They need coverage they can afford, evidence they can defend and a workflow that closes findings.")
cards = [
    ("Per-host economics punish growth", "Every new server, cloud instance or acquisition adds licence cost. Teams postpone coverage or buy host packs they cannot fully use.", "01", BLUE),
    ("Tool output is not a remediation plan", "Findings arrive in one system, ownership lives in another, and the evidence for audit is assembled by hand.", "02", TEAL),
    ("Alert noise erodes trust", "Generic content-discovery hits and unverified banner matches create work that the team learns to ignore.", "03", RGBColor(0xD9,0x77,0x06)),
    ("Data control is non-negotiable", "Credentials, asset inventories and assessment evidence often cannot leave the customer's environment.", "04", RGBColor(0xDC,0x26,0x26)),
]
for idx, (title, body, num, accent) in enumerate(cards):
    x = 0.7 + (idx % 2) * 6.1
    y = 2.2 + (idx // 2) * 2.2
    card(s, x, y, 5.75, 1.85, title, body, accent=accent, icon_text=num, title_size=13, body_size=10)
notes(s, "Frame the buying problem: cost of coverage, fragmented remediation, false positives, data residency. Avoid competitor bashing.")

# ------------------------------------------------------------ 3 introducing
s = prs.slides.add_slide(blank)
header(s, "Introducing Assay", "One platform from authorised scope to verified remediation.",
       "Assay combines discovery, assessment, risk intelligence, ownership, lifecycle and reporting in a single self-hosted product.")
pillars = [
    ("Assessment breadth", "Infrastructure, services, operating systems, web surface and authenticated Linux/Unix inventory in one assessment workflow.", BLUE),
    ("Evidence-based risk", "CVSS, CVE, CISA KEV, EPSS, asset criticality and exposure, with confidence and false-positive triage.", TEAL),
    ("Workflow, not a report", "Owner, due date, lifecycle status, retest and delta tracking — findings are managed until verified fixed.", RGBColor(0x7C,0x3A,0xED)),
    ("Unlimited commercial model", "No per-host, per-scan or per-user metering. One price for the platform, regardless of estate size.", RGBColor(0xD9,0x77,0x06)),
]
for idx, (title, body, accent) in enumerate(pillars):
    x = 0.7 + (idx % 2) * 6.1
    y = 2.15 + (idx // 2) * 1.85
    card(s, x, y, 5.75, 1.55, title, body, accent=accent, title_size=13, body_size=10)
text(s, "Current release 1.3  ·  Linux/Unix credentialed inventory included  ·  Windows, cloud and native RBAC on the published 2027 roadmap",
     0.7, 6.3, 12.0, 0.3, size=9, color=FAINT)
notes(s, "Four pillars. The last one is the commercial differentiator. Be explicit about current coverage vs roadmap on this slide and in Q&A.")

# ------------------------------------------------------------ 4 at a glance
s = prs.slides.add_slide(blank)
header(s, "At a glance", "Built for teams that need breadth, evidence and predictable cost.",
       "Assay is deployed by the customer, operated by the security team and backed by a support SLA.")
stat(s, 0.7, 2.15, 2.9, "Unlimited", "Hosts in scope", "No host, scan or finding metering", accent=BLUE)
stat(s, 3.78, 2.15, 2.9, "3", "Report formats", "HTML, CSV and print-ready PDF", accent=TEAL)
stat(s, 6.86, 2.15, 2.9, "Read-only", "Credentialed inventory", "Least-privilege SSH, no writes", accent=RGBColor(0x7C,0x3A,0xED))
stat(s, 9.94, 2.15, 2.65, "Self-hosted", "Data control", "No telemetry; credentials stay local", accent=RGBColor(0xD9,0x77,0x06))
# lower band
rounded(s, 0.7, 3.95, 12.0, 2.55, fill=WHITE, line=BORDER)
text(s, "What is included", 0.95, 4.15, 3.0, 0.3, size=14, color=NAVY, bold=True)
items = [
    ("Discovery & inventory", "FQDN, IP, CIDR, range and URL scope; OS, services, versions and ownership."),
    ("Assessment", "Network, service, operating-system, web surface and authenticated package inventory."),
    ("Risk & lifecycle", "KEV/EPSS enrichment, confidence, triage, owner, due date and verified-fixed workflow."),
    ("Reporting & API", "Executive/technical reports, CSV export, topology and OpenAPI documentation."),
]
for idx, (title, body) in enumerate(items):
    x = 0.95 + (idx % 2) * 5.95
    y = 4.6 + (idx // 2) * 0.9
    text(s, title, x, y, 2.2, 0.22, size=10.5, color=NAVY, bold=True)
    text(s, body, x + 2.2, y - 0.01, 3.55, 0.55, size=8.6, color=MUTED, spacing=1.0)
notes(s, "Keep this slide factual. Unlimited hosts and self-hosted are the two commercial anchors. Note roadmap where relevant.")

# ------------------------------------------------------------- 5 capabilities
s = prs.slides.add_slide(blank)
header(s, "Capabilities", "A complete assessment lifecycle, not a collection of point tools.",
       "Every phase produces a durable record: asset, finding, evidence, owner, status and report.")
caps = [
    ("Discover", "Authorised scope, live hosts, ports, services and operating systems.", BLUE, "01"),
    ("Inventory", "De-duplicated assets, OS/services, owner, criticality and exposure.", TEAL, "02"),
    ("Assess", "CVEs, missing patches, EOL software, web configuration and exposed content.", RGBColor(0x7C,0x3A,0xED), "03"),
    ("Authenticate", "Read-only Linux/Unix package inventory for confirmed patch evidence.", RGBColor(0xD9,0x77,0x06), "04"),
    ("Prioritise", "CVSS + KEV + EPSS + asset context; confidence and false-positive triage.", RGBColor(0xDC,0x26,0x26), "05"),
    ("Remediate", "Owner, due date, lifecycle, accepted risk and verified-fixed evidence.", RGBColor(0x02,0x84,0xC7), "06"),
    ("Report", "Executive and technical HTML, CSV and PDF with asset, patch and coverage sections.", TEAL, "07"),
    ("Automate", "REST API, schedules, delta tracking and topology export.", BLUE, "08"),
]
for idx, (title, body, accent, num) in enumerate(caps):
    x = 0.7 + (idx % 4) * 3.1
    y = 2.2 + (idx // 4) * 1.85
    card(s, x, y, 2.85, 1.6, title, body, accent=accent, icon_text=num, title_size=11.5, body_size=8.5)
text(s, "Current release boundaries: Linux/Unix credentialed inventory; Windows authenticated, cloud connectors, container posture and native RBAC/SSO are 2027 roadmap.",
     0.7, 6.25, 12.0, 0.4, size=8.5, color=FAINT)
notes(s, "Eight capability blocks. The roadmap footnote protects credibility; do not imply Windows credentialed is available.")

# --------------------------------------------------------------- 6 workflow
s = prs.slides.add_slide(blank)
header(s, "How it works", "A PTES-aligned workflow the operator can see and defend.",
       "Scope is explicit, phases are visible, evidence is captured and the final report is generated from the same record.")
steps = [
    ("01", "Scope", "Authorise targets, validate CIDR/range, set limits."),
    ("02", "Discover", "Resolve hosts, ports, services and operating systems."),
    ("03", "Enumerate", "Map web surface, technologies and authenticated inventory."),
    ("04", "Assess", "Correlate CVEs, missing patches, EOL and configuration."),
    ("05", "Prioritise", "Enrich with KEV/EPSS, asset context and confidence."),
    ("06", "Report", "Deliver evidence, remediation, coverage and limitations."),
]
for idx, (num, title, body) in enumerate(steps):
    x = 0.7 + idx * 2.02
    fill = PALE_BLUE if idx % 2 == 0 else PALE_TEAL
    accent = BLUE if idx % 2 == 0 else TEAL
    rounded(s, x, 2.2, 1.86, 2.2, fill=fill, line=accent, radius=0.08)
    text(s, num, x + 0.18, 2.38, 0.5, 0.35, size=18, color=accent, bold=True)
    text(s, title, x + 0.18, 2.85, 1.55, 0.28, size=12, color=NAVY, bold=True)
    text(s, body, x + 0.18, 3.2, 1.52, 0.95, size=8.2, color=MUTED, spacing=1.05)
    if idx < len(steps) - 1:
        text(s, "›", x + 1.87, 3.0, 0.18, 0.3, size=18, color=FAINT, bold=True)
rounded(s, 0.7, 4.85, 12.0, 1.45, fill=WHITE, line=BORDER)
text(s, "Visible execution", 0.95, 5.05, 2.6, 0.28, size=13, color=NAVY, bold=True)
text(s, "Every step records status, duration, findings, logs and errors. A partial run is reported as partial — missing coverage is never silently treated as a clean result.",
     0.95, 5.4, 7.3, 0.7, size=10, color=MUTED, spacing=1.05)
text(s, "Quick · Standard · Deep · Custom\nDetection-only defaults; invasive verification is explicit.",
     8.5, 5.05, 3.9, 0.9, size=8.8, color=TEAL, bold=True, spacing=1.1)
notes(s, "Explain the value of visible execution: auditability, troubleshooting, and no false clean results. Mention profiles and safe defaults.")

# ------------------------------------------------------------- 7 dashboard
s = prs.slides.add_slide(blank)
header(s, "Command centre", "Posture, risk and activity in one view.",
       "The dashboard answers: what do we own, what is exposed, what is known-exploited and what needs attention now?")
picture_frame(s, ASSETS / "dashboard.png", 0.7, 2.18, 8.1, 4.42)
# callouts
callout_data = [
    ("Risk-first KPIs", "Open findings, critical/high, KEV and EOL in the first row."),
    ("Trend, not a snapshot", "30/90/365-day view of new findings and scan activity."),
    ("Asset context", "Top assets ranked by weighted risk, not raw counts."),
]
for idx, (title, body) in enumerate(callout_data):
    y = 2.15 + idx * 1.45
    text(s, title, 9.1, y, 3.6, 0.24, size=11, color=NAVY, bold=True)
    text(s, body, 9.1, y + 0.29, 3.55, 0.65, size=8.8, color=MUTED, spacing=1.05)
notes(s, "Walk the dashboard left to right: KPIs, trend, top assets. The point is decision support, not a wall of numbers.")

# -------------------------------------------------------------- 8 assets/topology
s = prs.slides.add_slide(blank)
header(s, "Asset intelligence", "Know what exists before debating what matters.",
       "A living inventory with operating system, services, ownership, criticality, exposure and an automated topology view.")
picture_frame(s, ASSETS / "topology.png", 0.7, 2.18, 8.1, 4.42)
items = [
    ("De-duplicated inventory", "One asset per host and project; services per port/protocol."),
    ("Ownership built in", "Owner, criticality and exposure, editable by the operator."),
    ("Topology on demand", "Project or scan graph, with Mermaid copy/download for documentation."),
    ("EOL and KEV flags", "Lifecycle and exploitation context directly on the asset."),
]
for idx, (title, body) in enumerate(items):
    y = 2.1 + idx * 1.12
    text(s, title, 9.05, y, 3.7, 0.22, size=10.5, color=NAVY, bold=True)
    text(s, body, 9.05, y + 0.25, 3.65, 0.55, size=8.5, color=MUTED, spacing=1.0)
notes(s, "The topology is generated from the inventory, not drawn by hand. This is useful for client walkthroughs and architecture reviews.")

# ------------------------------------------------------------- 9 findings
s = prs.slides.add_slide(blank)
header(s, "Evidence, not noise", "Every finding carries the asset, the proof and a confidence level.",
       "Findings are normalised across engines and triaged before they reach a client report.")
picture_frame(s, ASSETS / "findings.png", 0.7, 2.18, 8.1, 4.42)
items = [
    ("Confidence", "Confirmed, likely or informational — visible in UI, API and reports."),
    ("Risk context", "CVE, CVSS, KEV, EPSS and a transparent composite score."),
    ("Evidence", "Request/response, matched version, advisory and validation outcome."),
    ("Triage", "False positive, accepted risk, assigned, mitigated, verified fixed."),
]
for idx, (title, body) in enumerate(items):
    y = 2.15 + idx * 1.08
    text(s, title, 9.1, y, 3.5, 0.22, size=10.5, color=NAVY, bold=True)
    text(s, body, 9.1, y + 0.25, 3.6, 0.55, size=8.4, color=MUTED, spacing=1.0)
notes(s, "False-positive control is a feature. Explain the soft-404 baseline and content validation in one sentence, then show confidence labels.")

# -------------------------------------------------------------- 10 continuous
s = prs.slides.add_slide(blank)
header(s, "Continuous, not annual", "Continuous scans, with delta and coverage protection.",
       "The platform distinguishes new, recurring, resolved and untested findings — so a skipped tool never looks like a fix.")
picture_frame(s, ASSETS / "scan-detail.png", 0.7, 2.18, 7.85, 4.32)
items = [
    ("Schedules", "Recurring runs with enable/pause, run-now and authorisation records."),
    ("Delta", "New, recurring, resolved and untested between completed scans."),
    ("Partial coverage", "If a tool or credential did not run, findings stay untested."),
    ("Audit", "Every run and triage change is recorded locally."),
]
for idx, (title, body) in enumerate(items):
    y = 2.15 + idx * 1.1
    text(s, title, 8.85, y, 3.6, 0.22, size=10.5, color=NAVY, bold=True)
    text(s, body, 8.85, y + 0.25, 3.7, 0.55, size=8.4, color=MUTED, spacing=1.0)
notes(s, "This is the difference between a scanner and a vulnerability management programme. Emphasise 'untested is not resolved'.")

# -------------------------------------------------------------- 11 reporting
s = prs.slides.add_slide(blank)
header(s, "Reporting that survives audit", "One evidence model for dashboard, API and client report.",
       "No re-keying, no spreadsheet assembly. Executive narrative and technical detail come from the same data.")
picture_frame(s, ASSETS / "reports.png", 0.7, 2.18, 7.85, 4.32)
formats = [
    ("HTML", "Self-contained, opens anywhere; management and client delivery."),
    ("CSV", "Excel-friendly register with confidence, KEV/EPSS, owner, due date and fixed version."),
    ("PDF", "Print-ready A4 with cover, executive summary, assets, patches/EOL, findings and appendices."),
]
for idx, (fmt, desc) in enumerate(formats):
    y = 2.15 + idx * 1.35
    text(s, fmt, 8.9, y, 1.1, 0.25, size=12, color=TEAL, bold=True)
    text(s, desc, 9.65, y, 3.0, 0.75, size=8.5, color=MUTED, spacing=1.05)
rounded(s, 8.9, 6.0, 3.75, 0.5, fill=PALE_BLUE, line=BLUE)
text(s, "False positives excluded from counts; informational items in appendix.", 9.05, 6.13, 3.5, 0.25, size=7.5, color=BLUE, bold=True)
notes(s, "Reports are generated from the same DB; numbers agree. Mention false-positive appendix and coverage/limitations sections.")

# -------------------------------------------------------------- 12 deployment
s = prs.slides.add_slide(blank)
header(s, "Customer-controlled by design", "Self-hosted. No telemetry. Credentials stay local.",
       "Deploy on a Linux host or VM, behind the customer's VPN, SSO and TLS termination.")
# architecture
rounded(s, 0.7, 2.2, 3.1, 1.55, fill=PALE_BLUE, line=BLUE)
text(s, "Customer environment", 0.95, 2.4, 2.6, 0.28, size=12, color=BLUE, bold=True)
text(s, "Linux host / VM\nEmbedded database · scan artefacts\nCustomer backup & monitoring", 0.95, 2.75, 2.6, 0.85, size=8.5, color=MUTED, spacing=1.1)
rounded(s, 4.2, 2.2, 3.1, 1.55, fill=WHITE, line=BORDER)
text(s, "Assay application", 4.45, 2.4, 2.6, 0.28, size=12, color=NAVY, bold=True)
text(s, "Web UI · REST API · scheduler\nAsset/risk/finding model\nReport engine", 4.45, 2.75, 2.6, 0.85, size=8.5, color=MUTED, spacing=1.1)
rounded(s, 7.7, 2.2, 2.4, 1.55, fill=PALE_TEAL, line=TEAL)
text(s, "Scanner worker", 7.95, 2.4, 2.0, 0.28, size=12, color=TEAL, bold=True)
text(s, "Docker container\nIsolated engine runtime\nRead-only credentials", 7.95, 2.75, 2.0, 0.85, size=8.5, color=MUTED, spacing=1.1)
rounded(s, 10.4, 2.2, 2.3, 1.55, fill=WHITE, line=BORDER)
text(s, "Authorised targets", 10.65, 2.4, 1.9, 0.28, size=12, color=NAVY, bold=True)
text(s, "Infrastructure\nWeb applications\nLinux / Unix hosts", 10.65, 2.75, 1.85, 0.85, size=8.5, color=MUTED, spacing=1.1)
text(s, "→", 3.78, 2.72, 0.35, 0.35, size=18, color=FAINT, bold=True)
text(s, "→", 7.28, 2.72, 0.35, 0.35, size=18, color=FAINT, bold=True)
text(s, "→", 10.08, 2.72, 0.35, 0.35, size=18, color=FAINT, bold=True)
controls = [
    ("Credentials", "Encrypted at rest; write-only API; never logged or reported."),
    ("Least privilege", "Read-only SSH inventory; no sudo, no writes, no file extraction."),
    ("Data residency", "Database, reports and artefacts stay local; feeds optional."),
    ("Access", "Customer SSO/VPN at the edge; native RBAC/SSO on the roadmap."),
]
for idx, (title, body) in enumerate(controls):
    x = 0.7 + (idx % 2) * 6.1
    y = 4.1 + (idx // 2) * 0.95
    text(s, title, x, y, 1.7, 0.22, size=10, color=TEAL, bold=True)
    text(s, body, x + 1.75, y - 0.01, 4.15, 0.5, size=8.4, color=MUTED, spacing=1.0)
notes(s, "Security is a buying criterion. Self-hosted, no telemetry, encrypted credentials, read-only SSH. Be explicit that native SSO/RBAC is roadmap.")

# -------------------------------------------------------------- 13 comparison
s = prs.slides.add_slide(blank)
header(s, "Why Assay", "A different operating model, not a slightly cheaper scanner.",
       "The comparison is about licensing, data control and workflow — not a feature-count contest.")
rows = [
    ("Licensing", "Per-host tiers, true-ups, module add-ons", "One subscription; unlimited hosts; no overage"),
    ("Data control", "Vendor cloud or appliance; residency varies", "Self-hosted; data and credentials stay local"),
    ("Workflow", "Scan and export; remediation elsewhere", "Asset, risk, lifecycle, schedule and report in one place"),
    ("Evidence", "Tool output; analyst validates manually", "Soft-404 baseline, content validation, confidence, triage"),
    ("Reporting", "Generic scan report; manual assembly", "Executive + technical HTML/CSV/PDF with coverage"),
    ("Time to value", "Procurement, deployment, training cycles", "Remote onboarding in days; first scan same week"),
]
# custom table
x, y, w = 0.7, 2.1, 12.0
col_w = [2.2, 4.6, 5.2]
# header
for idx, (label, width) in enumerate(zip(["Dimension", "Typical per-host scanner", "Assay Unlimited"], col_w)):
    xpos = x + sum(col_w[:idx])
    rounded(s, xpos, y, width - 0.05, 0.5, fill=NAVY, line=NAVY, radius=0.04)
    text(s, label, xpos + 0.14, y + 0.12, width - 0.2, 0.24, size=9.5, color=WHITE, bold=True)
for ridx, row in enumerate(rows):
    ypos = y + 0.5 + ridx * 0.57
    for idx, (value, width) in enumerate(zip(row, col_w)):
        xpos = x + sum(col_w[:idx])
        fill = WHITE if ridx % 2 == 0 else RGBColor(0xF8,0xFA,0xFC)
        rounded(s, xpos, ypos, width - 0.05, 0.55, fill=fill, line=BORDER, radius=0.03)
        text(s, value, xpos + 0.14, ypos + 0.11, width - 0.24, 0.34,
             size=8.3, color=NAVY if idx == 0 else MUTED, bold=(idx == 0))
text(s, "Comparison describes the category, not a named vendor. Current release boundaries apply.",
     0.7, 6.55, 12.0, 0.25, size=7.5, color=FAINT)
notes(s, "Do not disparage named competitors. Focus on the structural difference: unlimited licensing, local data, integrated workflow.")

# -------------------------------------------------------------- 14 economics
s = prs.slides.add_slide(blank)
header(s, "Economics at a glance", "The licence does not grow when the estate grows.",
       "Illustrative comparison at USD 10 per host per month for a typical per-host scanner; actual third-party pricing varies.")
chart_data = CategoryChartData()
chart_data.categories = ["100 hosts", "250 hosts", "500 hosts", "1,000 hosts"]
chart_data.add_series("Typical per-host scanner", (1000, 2500, 5000, 10000))
chart_data.add_series("Assay Unlimited", (1100, 1100, 1100, 1100))
chart = s.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(0.7), Inches(2.15),
                           Inches(7.3), Inches(3.9), chart_data)
chart_obj = chart.chart
chart_obj.has_legend = True
chart_obj.legend.position = XL_LEGEND_POSITION.BOTTOM
chart_obj.legend.include_in_layout = False
chart_obj.legend.font.size = Pt(9)
chart_obj.legend.font.name = FONT
chart_obj.legend.font.color.rgb = MUTED
plot = chart_obj.plots[0]
plot.gap_width = 55
plot.series[0].format.fill.solid(); plot.series[0].format.fill.fore_color.rgb = RGBColor(0xCB,0xD5,0xE1)
plot.series[1].format.fill.solid(); plot.series[1].format.fill.fore_color.rgb = BLUE
for series in plot.series:
    series.format.line.fill.background()
chart_obj.value_axis.has_major_gridlines = True
chart_obj.value_axis.major_gridlines.format.line.color.rgb = RGBColor(0xED,0xF2,0xF6)
chart_obj.value_axis.tick_labels.font.size = Pt(8)
chart_obj.value_axis.tick_labels.font.name = FONT
chart_obj.value_axis.tick_labels.font.color.rgb = MUTED
chart_obj.value_axis.tick_labels.number_format = '"$"#,##0'
chart_obj.category_axis.tick_labels.font.size = Pt(9)
chart_obj.category_axis.tick_labels.font.name = FONT
chart_obj.category_axis.tick_labels.font.color.rgb = NAVY
rounded(s, 8.35, 2.15, 4.3, 1.55, fill=PALE_BLUE, line=BLUE)
text(s, "$1,100", 8.6, 2.3, 3.8, 0.6, size=34, color=NAVY, bold=True, font=FONT_LIGHT)
text(s, "per month  ·  unlimited hosts", 8.62, 2.92, 3.6, 0.25, size=10, color=BLUE, bold=True)
text(s, "USD 13,200 per year", 8.62, 3.22, 3.6, 0.22, size=9, color=MUTED)
rounded(s, 8.35, 3.95, 4.3, 1.55, fill=WHITE, line=BORDER)
text(s, "No overage", 8.6, 4.12, 3.7, 0.28, size=12, color=TEAL, bold=True)
text(s, "No host packs. No per-scan fees. No mid-term true-up. The price is held for the initial term; renewal is capped at 5%.",
     8.6, 4.45, 3.8, 0.85, size=8.8, color=MUTED, spacing=1.08)
text(s, "Illustrative only. Mid-market per-host range assumed at USD 10/host/month; not a quote from any vendor.",
     0.7, 6.35, 12.0, 0.25, size=7.5, color=FAINT)
notes(s, "The chart is illustrative and labelled as such. At 500 hosts the per-host model is roughly 4-5x the Assay subscription at $10/host.")

# -------------------------------------------------------------- 15 SLA
s = prs.slides.add_slide(blank)
header(s, "Service level", "Support that matches a security-critical deployment.",
       "Included in the subscription; measured response, security updates and service credits.")
# table
headers = ["Severity", "Definition", "Initial response", "Resolution target"]
col_w = [1.7, 5.7, 2.3, 2.3]
x, y = 0.7, 2.15
for idx, (label, width) in enumerate(zip(headers, col_w)):
    xpos = x + sum(col_w[:idx])
    rounded(s, xpos, y, width - 0.06, 0.5, fill=NAVY, line=NAVY, radius=0.03)
    text(s, label, xpos + 0.12, y + 0.12, width - 0.18, 0.24, size=8.5, color=WHITE, bold=True)
sla_rows = [
    ("P1 Critical", "Production prevented or a product-introduced security exposure; no workaround.", "1 business hour", "2 business days"),
    ("P2 High", "Major function degraded or a supported workflow blocked for many users.", "4 business hours", "10 business days"),
    ("P3 Medium", "Function impaired with a workaround; non-critical defect.", "1 business day", "Next release"),
    ("P4 Low", "Question, cosmetic issue or enhancement request.", "3 business days", "Best effort"),
]
for ridx, row in enumerate(sla_rows):
    ypos = y + 0.5 + ridx * 0.52
    for idx, (value, width) in enumerate(zip(row, col_w)):
        xpos = x + sum(col_w[:idx])
        fill = WHITE if ridx % 2 == 0 else RGBColor(0xF8,0xFA,0xFC)
        rounded(s, xpos, ypos, width - 0.06, 0.5, fill=fill, line=BORDER, radius=0.02)
        text(s, value, xpos + 0.12, ypos + 0.12, width - 0.2, 0.4,
             size=7.8 if idx == 1 else 8.4, color=NAVY if idx == 0 else MUTED, bold=(idx == 0))
# SLA cards
sla_cards = [
    ("99.5%", "Monthly availability\nfor vendor-managed control services", TEAL),
    ("20%", "Maximum monthly\nservice credit", BLUE),
    ("5 days", "Target for critical\nsecurity fixes", RGBColor(0xD9,0x77,0x06)),
    ("24×7", "P1 intake through portal\nor emergency contact", RGBColor(0x7C,0x3A,0xED)),
]
for idx, (value, label, accent) in enumerate(sla_cards):
    x = 0.7 + idx * 3.1
    rounded(s, x, 4.92, 2.85, 1.12, fill=WHITE, line=BORDER)
    text(s, value, x + 0.22, 5.02, 2.4, 0.4, size=19, color=accent, bold=True, font=FONT_LIGHT)
    text(s, label, x + 0.22, 5.42, 2.45, 0.5, size=7.6, color=MUTED, spacing=1.0)
text(s, "Support hours: Sun–Thu 09:00–17:00 AST. Customer-hosted application availability depends on customer infrastructure; credits cover the vendor-managed control service. Full terms in the SLA document.",
     0.7, 6.28, 12.0, 0.35, size=7.5, color=FAINT)
notes(s, "Do not overpromise 24x7 human support. P1 intake is 24x7; response targets are defined. Availability applies to vendor-managed services; the app is customer-hosted.")

# -------------------------------------------------------------- 16 pricing
s = prs.slides.add_slide(blank)
header(s, "Licensing", "One plan. Unlimited hosts. No metering.",
       "Assay Unlimited is designed to be approved quickly and to stay predictable as the estate grows.")
# price panel
rounded(s, 0.7, 2.15, 4.0, 4.25, fill=NAVY, line=NAVY)
text(s, "ASSAY UNLIMITED", 0.98, 2.42, 3.4, 0.28, size=9, color=RGBColor(0x7F,0xD8,0xCF), bold=True)
text(s, "$1,100", 0.98, 2.76, 3.4, 0.75, size=42, color=WHITE, bold=True, font=FONT_LIGHT)
text(s, "per month · USD", 1.02, 3.48, 3.2, 0.26, size=10, color=RGBColor(0xC9,0xD6,0xE5))
text(s, "$13,200 per year", 1.02, 3.82, 3.2, 0.3, size=13, color=WHITE, bold=True)
line = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(1.02), Inches(4.22), Inches(3.3), Inches(0.01))
line.fill.solid(); line.fill.fore_color.rgb = RGBColor(0x2A,0x43,0x66); line.line.fill.background()
features = [
    "Unlimited authorised hosts",
    "Unlimited assessments",
    "Unlimited named users",
    "One production + one non-production",
    "Updates and SLA support",
    "Remote onboarding + training",
    "HTML / CSV / PDF reporting + API",
]
for idx, item in enumerate(features):
    text(s, "✓", 1.02, 4.4 + idx * 0.24, 0.2, 0.2, size=8, color=RGBColor(0x7F,0xD8,0xCF), bold=True)
    text(s, item, 1.28, 4.38 + idx * 0.24, 3.1, 0.2, size=8.2, color=WHITE)
# inclusions
rounded(s, 5.0, 2.15, 7.6, 2.55, fill=WHITE, line=BORDER)
text(s, "Included in the subscription", 5.25, 2.35, 4.0, 0.28, size=13, color=NAVY, bold=True)
inc = [
    ("Platform", "Self-hosted application, API, dashboard, reports, scheduling and topology."),
    ("Coverage", "Network, service, operating-system, web surface and Linux/Unix credentialed inventory."),
    ("Risk content", "CVE/CVSS, CISA KEV, EPSS, EOL lifecycle data and standard detection content."),
    ("Service", "SLA support, maintenance releases, onboarding and two training sessions."),
]
for idx, (title, body) in enumerate(inc):
    x = 5.25 + (idx % 2) * 3.6
    y = 2.75 + (idx // 2) * 0.85
    text(s, title, x, y, 3.2, 0.22, size=9.2, color=TEAL, bold=True)
    text(s, body, x, y + 0.22, 3.25, 0.55, size=7.8, color=MUTED, spacing=1.0)
# not included
rounded(s, 5.0, 4.95, 7.6, 1.45, fill=RGBColor(0xFF,0xFB,0xEB), line=RGBColor(0xFD,0xE6,0x8A))
text(s, "Optional or excluded", 5.25, 5.12, 3.5, 0.25, size=10, color=RGBColor(0x92,0x40,0x0E), bold=True)
text(s, "Managed private hosting · white-label/OEM · on-site delivery · custom development · compliance certification. Quoted separately.",
     5.25, 5.42, 7.0, 0.55, size=8.4, color=RGBColor(0x78,0x3F,0x0C), spacing=1.05)
text(s, "12-month term  ·  annual or monthly billing  ·  net 30  ·  taxes additional  ·  renewal capped at 5%",
     0.7, 6.62, 12.0, 0.25, size=8, color=FAINT)
notes(s, "Pricing is $1,100/month or $13,200/year, unlimited hosts. No per-host or per-scan fees. Be direct: this is the full commercial offer; optional services are separate.")

# -------------------------------------------------------------- 17 roadmap
s = prs.slides.add_slide(blank)
header(s, "Roadmap 2027", "2027 roadmap: enterprise readiness, coverage and scale.",
       "A directional plan; not a contractual commitment. Customer priorities shape sequencing.")
quarters = [
    ("Q1 2027", "Enterprise access & Windows", ["Native RBAC and SSO", "Authenticated Windows (WinRM)", "Scan exclusions", "Audit export"], BLUE),
    ("Q2 2027", "Workflow & integrations", ["Jira / ServiceNow", "Webhooks and SIEM events", "Report branding", "Remediation SLAs"], TEAL),
    ("Q3 2027", "Cloud & compliance", ["AWS / Azure inventory", "Container / Kubernetes posture", "Compliance packs", "Arabic UI"], RGBColor(0x7C,0x3A,0xED)),
    ("Q4 2027", "Scale & service-provider mode", ["Multi-tenant workspaces", "MSSP portal", "10k-host validation", "Managed hosting option"], RGBColor(0xD9,0x77,0x06)),
]
for idx, (q, theme, items, accent) in enumerate(quarters):
    x = 0.7 + idx * 3.1
    rounded(s, x, 2.3, 2.85, 3.45, fill=WHITE, line=BORDER)
    text(s, q, x + 0.2, 2.48, 2.4, 0.28, size=10, color=accent, bold=True)
    text(s, theme, x + 0.2, 2.8, 2.45, 0.6, size=12.5, color=NAVY, bold=True, spacing=0.95)
    for j, item in enumerate(items):
        text(s, "—", x + 0.2, 3.52 + j * 0.46, 0.2, 0.22, size=8, color=accent, bold=True)
        text(s, item, x + 0.42, 3.51 + j * 0.46, 2.2, 0.22, size=8.2, color=MUTED)
text(s, "Published quarterly. Roadmap items are not sold as current capabilities; the current release boundaries are documented in the proposal.",
     0.7, 6.15, 12.0, 0.3, size=8, color=FAINT)
notes(s, "Use the roadmap to show momentum, not to close current gaps. Emphasise Q1 Windows/RBAC, Q2 integrations, Q3 cloud/compliance, Q4 MSSP scale.")

# -------------------------------------------------------------- 18 next steps
s = prs.slides.add_slide(blank)
set_bg(s, NAVY)
add_logo(s, 0.75, 0.65, 0.55, dark=True)
text(s, "A focused validation,\nthen a first production scan.", 0.75, 1.85, 9.0, 1.45,
     size=34, color=WHITE, bold=True, font=FONT_LIGHT, spacing=0.98)
text(s, "A 30-day validation can cover deployment, one authorised estate, a baseline assessment, triage and a client-ready report.",
     0.78, 3.55, 7.7, 0.75, size=13, color=RGBColor(0xC9,0xD6,0xE5), spacing=1.15)
steps = [("01", "Technical validation", "Deploy in your environment; scan an agreed lab or low-risk scope."),
         ("02", "Commercial confirmation", "Confirm term, billing and the optional services you need."),
         ("03", "Onboarding", "Remote installation, first scan, training and support contacts.")]
for idx, (num, title, body) in enumerate(steps):
    x = 0.78 + idx * 4.15
    text(s, num, x, 4.65, 0.5, 0.3, size=12, color=RGBColor(0x7F,0xD8,0xCF), bold=True)
    text(s, title, x, 4.98, 3.6, 0.3, size=12, color=WHITE, bold=True)
    text(s, body, x, 5.32, 3.45, 0.65, size=8.5, color=RGBColor(0xB9,0xC9,0xDC), spacing=1.05)
line = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.78), Inches(6.35), Inches(11.9), Inches(0.01))
line.fill.solid(); line.fill.fore_color.rgb = RGBColor(0x2A,0x43,0x66); line.line.fill.background()
text(s, "Commercial contact: [name]  ·  [email]  ·  [phone]        Technical: [solutions engineer]  ·  [email]",
     0.78, 6.55, 11.8, 0.3, size=8.5, color=RGBColor(0x8F,0xA3,0xBF))
notes(s, "Close with a low-friction validation. Do not end on a discount; end on a defined next step.")

# Footers on all content slides
for idx, slide in enumerate(prs.slides, 1):
    if idx not in (1, 18):
        footer(slide, idx)

prs.save(OUT)
print("saved", OUT, "slides", len(prs.slides))
