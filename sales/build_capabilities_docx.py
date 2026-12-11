"""Build the client-facing Assay capabilities, SLA and licensing document."""
from __future__ import annotations

from datetime import date
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "sales" / "Assay_Capabilities_SLA_Licensing.docx"
LOGO = ROOT / "sales" / "assets" / "assay-logo.png"

NAVY = "0B1F3A"
BLUE = "2563EB"
TEAL = "0D9488"
INK = "0F172A"
MUTED = "64748B"
LIGHT = "F5F7FB"
PALE_BLUE = "EFF6FF"
PALE_TEAL = "F0FDFA"
AMBER = "FFFBEB"
BORDER = "E5E9F0"
WHITE = "FFFFFF"


def shade(cell, color: str) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), color)
    shd.set(qn("w:val"), "clear")
    tcPr.append(shd)


def cell_margins(cell, top=100, bottom=100, left=120, right=120) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    mar = OxmlElement("w:tcMar")
    for tag, value in (("top", top), ("bottom", bottom), ("start", left), ("end", right)):
        node = OxmlElement(f"w:{tag}")
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")
        mar.append(node)
    tcPr.append(mar)


def cell_border(cell, color=BORDER, size=6) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement("w:tcBorders")
    for edge in ("top", "left", "bottom", "right"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), str(size))
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), color)
        borders.append(el)
    tcPr.append(borders)


def para_border(paragraph, edge="bottom", color=BORDER, size=8) -> None:
    pPr = paragraph._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    el = OxmlElement(f"w:{edge}")
    el.set(qn("w:val"), "single")
    el.set(qn("w:sz"), str(size))
    el.set(qn("w:space"), "4")
    el.set(qn("w:color"), color)
    borders.append(el)
    pPr.append(borders)


def text_run(paragraph, text, *, bold=False, color=INK, size=10.5, font="Calibri", italic=False):
    run = paragraph.add_run(text)
    run.bold = bold
    run.italic = italic
    run.font.name = font
    run.font.size = Pt(size)
    run.font.color.rgb = RGBColor.from_string(color)
    return run


def add_field(paragraph, instr: str, placeholder: str = "") -> None:
    # A Word field needs begin / instruction / separate / result / end in
    # distinct runs; packing them into one run leaves the placeholder visible.
    begin_run = paragraph.add_run()
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    begin_run._r.append(begin)

    instr_run = paragraph.add_run()
    instr_el = OxmlElement("w:instrText")
    instr_el.set(qn("xml:space"), "preserve")
    instr_el.text = f" {instr} "
    instr_run._r.append(instr_el)

    sep_run = paragraph.add_run()
    sep = OxmlElement("w:fldChar")
    sep.set(qn("w:fldCharType"), "separate")
    sep_run._r.append(sep)

    result = paragraph.add_run(placeholder or "1")
    result.font.size = Pt(8.5)
    result.font.color.rgb = RGBColor.from_string(MUTED)

    end_run = paragraph.add_run()
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    end_run._r.append(end)


def add_table(doc, headers, rows, widths, *, font_size=9, header_fill=NAVY,
              zebra=True, first_col_bold=False, align_center_cols=()):
    table = doc.add_table(rows=1, cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    table.style = "Table Grid"
    hdr = table.rows[0]
    for idx, (cell, header) in enumerate(zip(hdr.cells, headers)):
        shade(cell, header_fill)
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        cell_margins(cell)
        cell.width = widths[idx]
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(0)
        if idx in align_center_cols:
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        text_run(p, header, bold=True, color=WHITE, size=font_size)
    for ridx, row in enumerate(rows):
        cells = table.add_row().cells
        for idx, (cell, value) in enumerate(zip(cells, row)):
            cell.width = widths[idx]
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            cell_margins(cell)
            if zebra and ridx % 2 == 1:
                shade(cell, "F8FAFC")
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.0
            if idx in align_center_cols:
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            text_run(p, str(value), bold=(first_col_bold and idx == 0), size=font_size)
    return table


def bullets(doc, items, *, size=10.5, color=INK, style="List Bullet"):
    for item in items:
        p = doc.add_paragraph(style=style)
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.left_indent = Cm(0.55)
        text_run(p, item, size=size, color=color)


def numbered(doc, items, *, size=10.5):
    bullets(doc, items, size=size, style="List Number")


def callout(doc, title, body, *, fill=PALE_BLUE, border=BLUE):
    table = doc.add_table(rows=1, cols=1)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = table.rows[0].cells[0]
    shade(cell, fill)
    cell_border(cell, border, 10)
    cell_margins(cell, top=150, bottom=150, left=180, right=180)
    p = cell.paragraphs[0]
    p.paragraph_format.space_after = Pt(2)
    text_run(p, title, bold=True, color=NAVY, size=10.5)
    p2 = cell.add_paragraph()
    p2.paragraph_format.space_after = Pt(0)
    p2.paragraph_format.line_spacing = 1.05
    text_run(p2, body, size=9.5, color=INK)


def h1(doc, text):
    p = doc.add_heading(text, level=1)
    p.paragraph_format.page_break_before = True
    return p


def h2(doc, text):
    return doc.add_heading(text, level=2)


def body(doc, text, *, size=10.5, after=5, color=INK):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(after)
    p.paragraph_format.line_spacing = 1.12
    text_run(p, text, size=size, color=color)
    return p


def kv_table(doc, rows, widths=(Cm(4.2), Cm(12.0))):
    table = doc.add_table(rows=0, cols=2)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    for key, value in rows:
        cells = table.add_row().cells
        cells[0].width, cells[1].width = widths
        shade(cells[0], LIGHT)
        cell_margins(cells[0]); cell_margins(cells[1])
        cell_border(cells[0]); cell_border(cells[1])
        p = cells[0].paragraphs[0]
        p.paragraph_format.space_after = Pt(0)
        text_run(p, key, bold=True, color=NAVY, size=9.5)
        p2 = cells[1].paragraphs[0]
        p2.paragraph_format.space_after = Pt(0)
        text_run(p2, value, size=9.5)
    return table


# ------------------------------------------------------------------ document
doc = Document()
section = doc.sections[0]
section.page_width = Cm(21.0)
section.page_height = Cm(29.7)
section.top_margin = Cm(2.0)
section.bottom_margin = Cm(1.8)
section.left_margin = Cm(2.2)
section.right_margin = Cm(2.2)
section.header_distance = Cm(0.8)
section.footer_distance = Cm(0.8)
section.different_first_page_header_footer = True

styles = doc.styles
normal = styles["Normal"]
normal.font.name = "Calibri"
normal.font.size = Pt(10.5)
normal.font.color.rgb = RGBColor.from_string(INK)
normal.paragraph_format.space_after = Pt(4)
normal.paragraph_format.line_spacing = 1.12

for name, size, color, before, after in (
        ("Heading 1", 20, NAVY, 0, 10),
        ("Heading 2", 13.5, BLUE, 14, 5),
        ("Heading 3", 11.5, NAVY, 10, 3)):
    style = styles[name]
    style.font.name = "Calibri"
    style.font.size = Pt(size)
    style.font.bold = True
    style.font.color.rgb = RGBColor.from_string(color)
    style.paragraph_format.space_before = Pt(before)
    style.paragraph_format.space_after = Pt(after)
    style.paragraph_format.keep_with_next = True

# Header / footer
header = section.header
hp = header.paragraphs[0]
hp.paragraph_format.space_after = Pt(2)
text_run(hp, "ASSAY", bold=True, color=NAVY, size=9)
text_run(hp, "   Capabilities, Service Level Agreement & Licensing", color=MUTED, size=8.5)
para_border(hp, "bottom", BORDER, 4)

footer = section.footer
fp = footer.paragraphs[0]
fp.paragraph_format.tab_stops.add_tab_stop(Cm(16.6), WD_TAB_ALIGNMENT.RIGHT)
text_run(fp, "Confidential — commercial in confidence", color=MUTED, size=8)
fp.add_run("\t")
text_run(fp, "Page ", color=MUTED, size=8)
add_field(fp, "PAGE", "1")
text_run(fp, " of ", color=MUTED, size=8)
add_field(fp, "NUMPAGES", "1")

# Core properties
props = doc.core_properties
props.title = "Assay — Capabilities, SLA and Licensing"
props.subject = "Commercial proposal for Assay vulnerability assessment and management platform"
props.author = "Assay Product Team"
props.keywords = "vulnerability management, VA, SLA, licensing, Assay"

# ---------------------------------------------------------------- cover page
band = doc.add_table(rows=1, cols=1)
band.alignment = WD_TABLE_ALIGNMENT.CENTER
cell = band.rows[0].cells[0]
shade(cell, NAVY)
cell_margins(cell, top=220, bottom=220, left=260, right=260)
p = cell.paragraphs[0]
p.paragraph_format.space_after = Pt(0)
text_run(p, "A S S A Y", bold=True, color=WHITE, size=22)

spacer = doc.add_paragraph()
spacer.paragraph_format.space_after = Pt(40)
doc.add_picture(str(LOGO), width=Inches(1.15))
p = doc.add_paragraph()
p.paragraph_format.space_before = Pt(18)
p.paragraph_format.space_after = Pt(2)
text_run(p, "Vulnerability Assessment & Management", bold=True, color=NAVY, size=27)
p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(26)
text_run(p, "Capabilities, Service Level Agreement and Licensing", color=BLUE, size=16)

p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(30)
text_run(p, "A self-hosted, unlimited-host platform for continuous discovery, assessment, prioritisation and remediation.", color=MUTED, size=11.5)

kv_table(doc, [
    ("Document", "Commercial proposal — client evaluation copy"),
    ("Version", "1.0 (December 2026)"),
    ("Product release", "Assay 1.3"),
    ("Prepared for", "Prospective customer"),
    ("Classification", "Confidential — commercial in confidence"),
], widths=(Cm(4.0), Cm(12.2)))

p = doc.add_paragraph()
p.paragraph_format.space_before = Pt(60)
text_run(p, "Unlimited hosts  ·  No per-scan fees  ·  Customer-controlled data", color=TEAL, size=10.5, bold=True)
p = doc.add_paragraph()
text_run(p, "This document describes product capabilities, the support service level and commercial licensing. It is not a contract; the signed subscription agreement and order form prevail.", color=MUTED, size=8.5)

# ------------------------------------------------------------ document control
h1(doc, "Document control")
body(doc, "This proposal is intended for evaluation by the prospective customer's security, procurement and finance stakeholders. It describes the current commercial release of Assay and the service commitments that accompany a subscription.")
add_table(doc, ["Item", "Detail"], [
    ("Product", "Assay vulnerability assessment and management platform"),
    ("Release covered", "Assay 1.3 (December 2026)"),
    ("Document owner", "Assay Product Team"),
    ("Status", "Issued for client evaluation"),
    ("Validity", "30 days from issue unless extended in writing"),
    ("Related documents", "Public product roadmap; subscription agreement; order form; data processing addendum"),
], widths=(Cm(4.0), Cm(12.2)), font_size=9)

h2(doc, "Contents")
toc = [
    "Executive summary", "Product overview", "Capabilities in detail",
    "How Assay works", "Coverage and current boundaries", "Deployment, security and operations",
    "Service level agreement", "Licensing and pricing", "Why Assay",
    "Onboarding and support model", "Public roadmap summary", "Commercial terms and assumptions",
    "Glossary",
]
for idx, item in enumerate(toc, 1):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.left_indent = Cm(0.2)
    text_run(p, f"{idx:02d}", bold=True, color=BLUE, size=9)
    text_run(p, f"   {item}", size=10)

# --------------------------------------------------------------- executive summary
h1(doc, "Executive summary")
body(doc, "Assay is a self-hosted vulnerability assessment and management platform built for security teams that need continuous, evidence-based visibility across infrastructure and web estates without per-host licensing. It combines asset discovery, network and web assessment, authenticated read-only inventory, risk intelligence, remediation tracking and client-ready reporting in one operating workflow.")
body(doc, "The commercial edition is deliberately simple: one subscription, unlimited authorised hosts, unlimited assessments and no metered overage. It runs in the customer's environment, keeps assessment data and credentials under customer control, and requires only a Linux host or virtual machine plus the customer's scanning network access.")
add_table(doc, ["Outcome", "What the customer gets"], [
    ("Know the estate", "De-duplicated asset inventory with operating system, services, versions, ownership and exposure context."),
    ("Find what matters", "Infrastructure and web findings with CVSS, CVE, CWE, evidence, confidence and false-positive triage."),
    ("Prioritise with context", "CISA KEV and FIRST EPSS enrichment, asset criticality and exposure, and a transparent composite risk score."),
    ("Fix and verify", "Lifecycle status, owner, due date, remediation guidance and re-scan evidence."),
    ("Prove it", "Executive and technical HTML, CSV and PDF reports, asset inventory, coverage statements and limitations."),
], widths=(Cm(4.2), Cm(12.0)), font_size=9, first_col_bold=True)
callout(doc, "Commercial summary", "Assay Unlimited: USD 1,100 per month (USD 13,200 per year), with unlimited hosts, unlimited assessments and included support. No per-host, per-scan or per-user metering. See Section 7.")

# ------------------------------------------------------------------ product overview
h1(doc, "1. Product overview")
body(doc, "Assay is designed for organisations that run periodic or continuous vulnerability assessment programmes: internal security teams, managed security service providers, regulated enterprises and consultancies. It is delivered as a self-hosted web application with a scanner worker that can run on the same host or in an isolated container.")
h2(doc, "1.1 What Assay is")
bullets(doc, [
    "A vulnerability assessment and management platform, not a checklist or a single scanner.",
    "A workflow that takes an authorised target list through discovery, enumeration, assessment, risk enrichment, remediation and reporting.",
    "A self-hosted product: the database, reports, scan artefacts and credentials remain in the customer's environment.",
    "A commercial subscription with no host-based metering: the customer pays for the platform, not for the size of the estate.",
])
h2(doc, "1.2 Who it is for")
add_table(doc, ["Customer type", "Primary use"], [
    ("Internal security team", "Continuous visibility over data-centre, office and cloud-adjacent estates; remediation tracking; audit evidence."),
    ("Cybersecurity service provider", "Multi-project assessments for clients, branded reporting and repeatable delivery from one deployment."),
    ("Regulated enterprise", "Evidence of assessment coverage, asset ownership and risk treatment for internal and external audits."),
    ("Consultancy", "Fast scoping, repeatable PTES-aligned assessments, consistent deliverables, less manual report assembly."),
], widths=(Cm(4.6), Cm(11.6)), font_size=9, first_col_bold=True)
h2(doc, "1.3 Product principles")
bullets(doc, [
    "Authorised by default: every scan records an authorisation reference and the operator's confirmation.",
    "Detection over exploitation: Quick and Standard profiles are non-exploitative; invasive verification is opt-in.",
    "Evidence first: every finding carries the asset, the observed value, the detecting method, a confidence level and remediation guidance.",
    "No licence sprawl: unlimited hosts, one price, no overage surprises.",
    "Customer-controlled data: no telemetry; outbound enrichment feeds are optional.",
])

# -------------------------------------------------------------------- capabilities
h1(doc, "2. Capabilities in detail")
body(doc, "The capability model follows the assessment lifecycle rather than a list of individual scanning engines. This keeps the commercial description stable as the underlying detection coverage grows.")
h2(doc, "2.1 Capability summary")
add_table(doc, ["Capability", "What it delivers", "Included"], [
    ("Asset discovery & inventory", "Unique hosts, IPs, operating systems, services, versions, owner, criticality and exposure.", "Yes"),
    ("Infrastructure assessment", "Exposed services, version and patch exposure, applicable CVEs, end-of-life software and service misconfigurations.", "Yes"),
    ("Credentialed read-only inventory", "Authenticated package/OS inventory over SSH for Linux/Unix, improving patch and version accuracy without sudo or writes.", "Yes"),
    ("Web application assessment", "Surface discovery, server configuration, headers/TLS, known component issues and safe template checks.", "Yes"),
    ("Risk intelligence", "CVSS, CVE, CWE, CISA KEV, FIRST EPSS, asset criticality and exposure context.", "Yes"),
    ("False-positive control", "Soft-404 baselining, content validation, confidence levels, evidence and analyst triage.", "Yes"),
    ("Remediation lifecycle", "Status, owner, due date, notes, accepted risk, mitigated and verified-fixed tracking.", "Yes"),
    ("Scheduling & delta", "Recurring assessments, new/recurring/resolved/untested tracking, partial-coverage protection.", "Yes"),
    ("Reporting", "Executive and technical HTML, CSV and PDF reports; asset, patch/EOL, risk and coverage sections.", "Yes"),
    ("API & automation", "REST API, OpenAPI documentation, CSV export and scriptable workflows.", "Yes"),
    ("Scale", "Unlimited authorised hosts, assessments and named users within the licensed organisation.", "Yes"),
], widths=(Cm(4.2), Cm(10.7), Cm(1.5)), font_size=8.5, first_col_bold=True, align_center_cols=(2,))

h2(doc, "2.2 Asset discovery and inventory")
body(doc, "Assay builds a living inventory from every assessment. Assets are de-duplicated per project and host, and services per port and protocol. The inventory is the foundation for scoping, ownership, risk and reporting rather than a by-product of the scan.")
bullets(doc, [
    "FQDN, IP, CIDR, range and URL targets, with validation and host-count controls at scan creation.",
    "Operating system, hostname, IP, service, product, version, banner and CPE where observable.",
    "Owner, criticality and exposure (external, internal, DMZ, partner) editable by the operator.",
    "Per-asset finding counts, severity mix, KEV/EOL flags and last-seen timestamps.",
    "Project- and scan-scoped topology graph, exportable as Mermaid for documentation.",
])

h2(doc, "2.3 Infrastructure and operating system assessment")
body(doc, "The platform assesses exposed network services and maps observed versions to vulnerability and lifecycle intelligence. Coverage is deliberately evidence-aware: a banner correlation is labelled likely; an authenticated package match is labelled confirmed.")
bullets(doc, [
    "Port and service discovery with version detection and optional operating-system fingerprinting.",
    "Vulnerability-script correlation for exposed services, producing CVE and CVSS evidence.",
    "Missing-patch identification with installed version, fixed version and advisory reference.",
    "End-of-life detection for operating systems and common server components, using a curated lifecycle table.",
    "Sensitive-service detection (remote administration, database, file-sharing, unauthenticated services) with exposure-aware severity.",
])

h2(doc, "2.4 Credentialed read-only assessment")
body(doc, "For Linux and Unix hosts, the customer can attach a least-privilege SSH credential to an assessment. Assay performs a read-only inventory and never writes to the target or escalates privileges. Credentials are encrypted at rest and never returned by the API or written to logs or reports.")
bullets(doc, [
    "Read-only commands only: OS release, kernel, hostname, identity, listening sockets and package inventory.",
    "Package-to-advisory correlation with installed and fixed versions; confirmed confidence when the exact package version is matched.",
    "No sudo, no file extraction, no configuration changes and no credential exposure.",
    "Credential usage is audited; the operator can delete a credential at any time.",
    "Windows authenticated coverage is on the published roadmap; current Windows coverage is agentless.",
])

h2(doc, "2.5 Web application assessment")
body(doc, "Assay provides a safe web surface assessment suitable for recurring exposure management, not a replacement for a deep manual penetration test.")
bullets(doc, [
    "Content and endpoint discovery with per-origin soft-404 baselining and content validation, reducing false positives.",
    "Technology fingerprinting for server, framework and component context.",
    "Security-header, cookie, TLS and server-configuration checks.",
    "Known-component and template-driven checks with CVE/CWE mapping and evidence.",
    "Safe defaults: the Standard profile avoids exploitation; invasive verification is a separate, explicit choice.",
])

h2(doc, "2.6 Risk intelligence and prioritisation")
body(doc, "Assay does not present every finding as equally urgent. It combines technical severity with exploitation and asset context, while keeping the model transparent.")
add_table(doc, ["Signal", "Role in prioritisation"], [
    ("CVSS base score", "Technical severity of the weakness."),
    ("CISA KEV", "Known exploitation in the wild; raises urgency materially."),
    ("FIRST EPSS", "Probability of exploitation activity in the next 30 days."),
    ("Asset criticality", "Business importance of the affected asset."),
    ("Exposure", "Internet, DMZ, internal or partner-facing context."),
    ("Confidence", "Confirmed, likely or informational; prevents false certainty."),
], widths=(Cm(4.2), Cm(12.0)), font_size=9, first_col_bold=True)
body(doc, "The composite score is capped at 100 and is advisory. It is not a universal risk rating and does not replace the customer's risk methodology. Informational observations are excluded from risk counts and from the key-findings section of reports.")

h2(doc, "2.7 False-positive control and evidence")
body(doc, "The platform treats evidence quality as a product feature. For content discovery, each origin is baselined with random paths before fuzzing; responses identical to the soft-404 shell are discarded. Sensitive files are only reported after a real retrieval validates their content. 4xx responses are not treated as exposed files.")
bullets(doc, [
    "Confidence labels: confirmed, likely and informational, visible in the UI, API and reports.",
    "Evidence capture: request/response context, matched version, advisory identifier, script evidence and asset identity.",
    "Analyst triage: false positive, accepted risk, assigned, mitigated and verified fixed.",
    "Reports exclude false positives from every count and place them in a separate triage appendix.",
])

h2(doc, "2.8 Remediation lifecycle")
body(doc, "Findings are not a static list. Each item carries an owner, due date and lifecycle state, and the platform distinguishes a genuinely resolved finding from one that was not retested.")
add_table(doc, ["State", "Meaning"], [
    ("Open / triaged", "Recorded and validated; triage in progress."),
    ("Assigned", "Owner and due date set."),
    ("Risk accepted", "Documented business decision; remains visible."),
    ("Mitigated", "Compensating control applied; not necessarily patched."),
    ("Verified fixed", "Re-tested and no longer observed."),
    ("False positive", "Excluded from risk counts and reports."),
], widths=(Cm(3.6), Cm(12.6)), font_size=9, first_col_bold=True)

h2(doc, "2.9 Continuous assessment, schedules and delta")
bullets(doc, [
    "Recurring assessments at a chosen interval, with enable/pause and run-now controls.",
    "Delta between consecutive completed scans: new, recurring, resolved and untested.",
    "Partial-coverage protection: if a tool did not run or authenticated inventory failed, missing findings become untested, never auto-resolved.",
    "Scheduled runs carry an explicit authorisation record and appear in the audit trail.",
])

h2(doc, "2.10 Reporting")
body(doc, "Reports are generated from the same evidence model used by the UI, so the numbers agree across dashboard, findings and PDF. The standard pack includes an executive summary, scope and methodology, asset inventory, missing patches and EOL, findings overview, detailed findings, and appendices for informational observations, triage and coverage.")
add_table(doc, ["Format", "Typical use"], [
    ("HTML", "Self-contained client deliverable; opens without external assets."),
    ("CSV", "Excel-friendly finding register with lifecycle, confidence, KEV/EPSS and fixed-version fields."),
    ("PDF", "Print-ready A4 report for management, audit and client delivery."),
], widths=(Cm(3.0), Cm(13.2)), font_size=9, first_col_bold=True)

h2(doc, "2.11 API and automation")
bullets(doc, [
    "REST API with OpenAPI 3 documentation at /api/docs.",
    "Projects, targets, scans, findings, assets, schedules, credentials and reports.",
    "Filterable findings, facets, CSV export and lifecycle updates.",
    "Designed for integration with ticketing, SIEM/SOAR and reporting pipelines; native connectors are on the roadmap.",
])

h2(doc, "2.12 Deployment and security posture")
bullets(doc, [
    "Self-hosted on a customer Linux host or VM; optional Docker-based scanner worker.",
    "Embedded SQLite (WAL) database, local artefacts and no telemetry.",
    "Credential encryption at rest with a local key; write-only credential API.",
    "Loopback-first deployment or behind the customer's VPN/reverse proxy and SSO.",
    "Audit trail for scans, triage, credentials, schedules and settings.",
])

# --------------------------------------------------------------- how it works
h1(doc, "3. How Assay works")
body(doc, "Assay follows a PTES-aligned assessment lifecycle. The workflow is intentionally visible: the operator can see every phase, the tools that ran, the time taken, the findings produced and the evidence behind them.")
h2(doc, "3.1 Assessment workflow")
steps = [("1", "Scope", "Authorise targets, validate CIDR/ranges, set limits."),
         ("2", "Discover", "Resolve live hosts, ports, services and operating systems."),
         ("3", "Enumerate", "Map content, technologies and authenticated inventory."),
         ("4", "Assess", "Correlate vulnerabilities, patches, EOL and configuration."),
         ("5", "Prioritise", "Enrich with KEV/EPSS, asset context and confidence."),
         ("6", "Report", "Deliver findings, evidence, remediation and coverage.")]
table = doc.add_table(rows=1, cols=len(steps))
table.alignment = WD_TABLE_ALIGNMENT.CENTER
for idx, (num, title, desc) in enumerate(steps):
    cell = table.rows[0].cells[idx]
    shade(cell, PALE_BLUE if idx % 2 == 0 else PALE_TEAL)
    cell_border(cell, BLUE if idx % 2 == 0 else TEAL, 8)
    cell_margins(cell, top=130, bottom=130, left=100, right=100)
    p = cell.paragraphs[0]
    p.paragraph_format.space_after = Pt(2)
    text_run(p, num, bold=True, color=BLUE if idx % 2 == 0 else TEAL, size=13)
    p2 = cell.add_paragraph()
    p2.paragraph_format.space_after = Pt(1)
    text_run(p2, title, bold=True, color=NAVY, size=9.5)
    p3 = cell.add_paragraph()
    p3.paragraph_format.space_after = Pt(0)
    text_run(p3, desc, color=MUTED, size=7.5)

h2(doc, "3.2 Profiles and safety")
add_table(doc, ["Profile", "Intent", "Default posture"], [
    ("Quick", "Fast surface check for a first look or frequent lightweight monitoring.", "Detection-only"),
    ("Standard", "Broad assessment of infrastructure and web surface, risk enrichment and reporting.", "Detection-only"),
    ("Deep", "Full assessment including optional SQL-injection verification and credential checks.", "Explicit authorisation; intrusive tools opt-in"),
    ("Custom", "Exact tool selection and tuning for a specific engagement or change window.", "Operator-defined"),
], widths=(Cm(3.0), Cm(9.6), Cm(4.0)), font_size=9, first_col_bold=True)

h2(doc, "3.3 What the operator sees")
bullets(doc, [
    "A live scan timeline with every phase, status, duration and finding count.",
    "Per-step logs and command context for audit and troubleshooting.",
    "A severity, confidence and lifecycle view of the estate.",
    "Asset topology for the project or a single scan.",
    "Report generation from the same record, without re-keying data.",
])

# ---------------------------------------------------------- coverage boundaries
h1(doc, "4. Coverage and current boundaries")
body(doc, "The following table is a commitment to transparency. It distinguishes what is included in the current commercial release from what is on the published roadmap. It avoids the common practice of listing roadmap items as available capabilities.")
add_table(doc, ["Area", "Current release (1.3)", "Roadmap"], [
    ("Linux / Unix credentialed inventory", "Included: read-only SSH, package/OS inventory, OSV-based missing-patch evidence.", "Extended package-manager and distribution coverage."),
    ("Windows assets", "Agentless discovery, service/version exposure and EOL matching.", "Authenticated Windows (WinRM) assessment — Q1 2027."),
    ("Network devices", "Service/version discovery, vulnerability-script correlation and EOL checks.", "Vendor-specific device profiles and configuration assessment."),
    ("Web applications", "Surface discovery, headers/TLS, known-component checks and safe templates.", "Deeper API/OpenAPI and authenticated crawl coverage."),
    ("Cloud estates", "Reachable cloud-hosted assets through the same assessment workflow.", "Native AWS/Azure/GCP inventory connectors — 2027."),
    ("Containers / Kubernetes", "Reachable container-exposed services.", "Image and cluster posture assessment — 2027."),
    ("Multi-tenancy / RBAC", "Single-tenant deployment; customer SSO/VPN at the network edge.", "Native SSO, RBAC and tenant isolation — 2027."),
    ("Host limit", "Unlimited authorised hosts.", "No planned host metering."),
], widths=(Cm(4.0), Cm(8.4), Cm(4.2)), font_size=8.5, first_col_bold=True)
callout(doc, "Positioning", "Assay is comparable in assessment scope to established enterprise vulnerability scanners for network and web surface coverage, but is delivered as an integrated, self-hosted, unlimited-host platform with asset, risk, remediation and reporting workflows in one product.", fill=PALE_TEAL, border=TEAL)

# ---------------------------------------------------------- deployment/security
h1(doc, "5. Deployment, security and operations")
h2(doc, "5.1 Reference deployment")
body(doc, "The reference deployment is a single Linux host or virtual machine running the Assay application and its embedded database, with an optional Docker-based scanner worker on the same or a separate host. A typical starter deployment uses 4 vCPU, 8 GB RAM and 100 GB of storage; exact sizing depends on scan concurrency, retention and host count.")
bullets(doc, [
    "Supported: current LTS Linux distributions with Python 3.11+ and Docker for the scanner worker.",
    "Network: outbound access to targets; optional outbound access to public enrichment feeds.",
    "Data: database, scan artefacts and reports under a single data directory; customer-managed backup.",
    "Scaling: increase worker capacity or separate scanner workers; no host-based licence change.",
])
h2(doc, "5.2 Security controls")
add_table(doc, ["Control", "Implementation"], [
    ("Authorisation", "Every scan requires an explicit confirmation and reference; recorded in the audit trail."),
    ("Credentials", "Encrypted at rest; write-only API; never returned, logged or included in reports."),
    ("Least privilege", "Credentialed inventory runs read-only commands without sudo or file extraction."),
    ("Data residency", "Self-hosted; no telemetry; enrichment feeds can be disabled for air-gapped use."),
    ("Audit", "Scan, triage, credential, schedule and settings events are recorded locally."),
    ("Transport", "Deploy behind customer TLS; loopback-first by default."),
    ("Access control", "Customer-managed SSO/VPN/reverse proxy at the network edge; native RBAC/SSO on the roadmap."),
], widths=(Cm(3.8), Cm(12.4)), font_size=9, first_col_bold=True)
h2(doc, "5.3 Customer responsibilities")
bullets(doc, [
    "Provide and maintain the host, network path, TLS termination and authentication layer.",
    "Authorise targets and ensure the legal right to assess them.",
    "Operate backups, monitoring and patching of the underlying operating system.",
    "Protect and rotate credentials and the local encryption key.",
    "Nominate up to five support contacts and a severity-1 escalation contact.",
])

# ------------------------------------------------------------------------- SLA
h1(doc, "6. Service level agreement")
body(doc, "This section summarises the support service level included in the Assay Unlimited subscription. It is intended to be incorporated into the subscription agreement. Capitalised terms have the meaning given in that agreement.")
h2(doc, "6.1 Scope and support hours")
bullets(doc, [
    "Coverage: Assay software, licensed features, documented APIs and supported deployment configuration.",
    "Standard support hours: Sunday–Thursday, 09:00–17:00 Arabia Standard Time (UTC+3), excluding public holidays.",
    "Severity-1 incidents may be reported 24×7 through the support portal or the emergency contact; initial acknowledgement targets are in the table below.",
    "Channels: support portal, email and the nominated emergency contact for Severity 1.",
    "Named contacts: up to five customer contacts; unlimited incidents within fair use.",
    "Language: English; Arabic-language support is on the 2027 roadmap.",
])
h2(doc, "6.2 Severity definitions and response targets")
add_table(doc, ["Severity", "Definition", "Initial response", "Workaround target", "Resolution target"], [
    ("P1 — Critical", "Production use is prevented, a security exposure is introduced by the product, or a confirmed data-integrity issue; no reasonable workaround.", "1 business hour (24×7 intake, human response as soon as practicable)", "4 business hours", "2 business days"),
    ("P2 — High", "Major function is degraded, a supported workflow is blocked, or a significant number of users are affected.", "4 business hours", "2 business days", "10 business days"),
    ("P3 — Medium", "A function is impaired but a workaround exists; non-critical defects or documentation issues.", "1 business day", "10 business days", "Next planned release"),
    ("P4 — Low", "Questions, cosmetic issues, enhancement requests and general guidance.", "3 business days", "Not applicable", "Best effort / roadmap review"),
], widths=(Cm(2.4), Cm(6.8), Cm(2.8), Cm(2.2), Cm(2.0)), font_size=7.8)
body(doc, "Response clocks start when the incident is received through an agreed channel with sufficient information and authorised contacts. Time spent waiting for customer input, access or third-party action is excluded.", size=8.5, color=MUTED)
h2(doc, "6.3 Availability and service credits")
body(doc, "Assay is self-hosted. The availability of the customer's application instance therefore depends on the customer's infrastructure, network and operating practices. The subscription includes a 99.5% monthly availability commitment for vendor-managed control services (licence validation, update distribution and the support portal), measured monthly, excluding scheduled maintenance, customer-side failures and force majeure.")
add_table(doc, ["Measured shortfall (monthly)", "Service credit"], [
    ("Below 99.5% but at or above 99.0%", "5% of the monthly subscription fee"),
    ("Below 99.0% but at or above 98.0%", "10% of the monthly subscription fee"),
    ("Below 98.0%", "15% of the monthly subscription fee"),
    ("Missed P1 initial-response target", "5% of the monthly subscription fee per occurrence"),
    ("Aggregate cap", "20% of the monthly subscription fee for the affected month"),
], widths=(Cm(8.4), Cm(7.8)), font_size=9)
body(doc, "Credits are applied to the next invoice, are not cash-refundable, and are the sole remedy for the measured shortfall. The customer must request a credit within 30 days of the end of the affected month with supporting evidence. Credits do not apply to customer-hosted application downtime caused by customer infrastructure.", size=8.5, color=MUTED)
h2(doc, "6.4 Maintenance and security updates")
bullets(doc, [
    "Planned maintenance: Sundays 01:00–05:00 AST where possible, with at least five business days' notice for non-emergency work.",
    "Emergency security maintenance may occur with shorter notice and will be communicated through the support portal.",
    "Security updates: critical fixes targeted within five business days of a validated vendor fix; high severity within 15 business days; other fixes in the monthly/quarterly release train.",
    "Feature releases: quarterly, with monthly maintenance releases as required.",
    "Release notes and upgrade guidance are provided for every supported release.",
])
h2(doc, "6.5 Recovery and business continuity")
bullets(doc, [
    "Vendor-managed control services: target recovery time objective (RTO) 8 hours; recovery point objective (RPO) 24 hours.",
    "Customer-hosted data: the customer owns backup and recovery. Assay provides documented backup/restore guidance and validates the procedure during onboarding.",
    "A documented business-continuity runbook is available on request; an annual recovery test is recommended.",
])
h2(doc, "6.6 Exclusions and governance")
bullets(doc, [
    "Excluded: customer network, host, storage, TLS, SSO and backup failures; unauthorised modifications; third-party software and feeds; force majeure; targets the customer is not authorised to assess.",
    "The SLA does not cover the security posture of the customer's targets or the completeness of any particular assessment methodology.",
    "Monthly service review with support metrics; quarterly roadmap and health review; annual deployment review.",
    "Escalation: support lead → engineering lead → product director, with the customer's nominated escalation contact.",
])

# ---------------------------------------------------------------- licensing
h1(doc, "7. Licensing and pricing")
body(doc, "Assay is licensed as a single, unlimited-host subscription. The price is intentionally simple: the customer pays for the platform and support, not for the number of hosts, scans or findings. This aligns the product with customers whose estates grow or fluctuate.")
h2(doc, "7.1 Assay Unlimited subscription")
add_table(doc, ["Commercial item", "Included"], [
    ("List price", "USD 1,100 per month"),
    ("Annual contract value", "USD 13,200 per year"),
    ("Licensed metric", "Per organisation, per deployment — not per host, scan, user or finding"),
    ("Host limit", "Unlimited authorised hosts"),
    ("Assessment limit", "Unlimited assessments and findings within fair use"),
    ("Named users", "Unlimited users within the licensed organisation"),
    ("Production deployment", "One production instance"),
    ("Non-production", "One non-production instance for testing, staging or standby"),
    ("Support", "SLA-backed support as described in Section 6"),
    ("Updates", "All maintenance and feature releases during the term"),
    ("Onboarding", "Remote onboarding and two training sessions"),
    ("Reporting", "Standard HTML, CSV and PDF reporting"),
    ("API", "REST API and OpenAPI documentation"),
], widths=(Cm(5.2), Cm(11.0)), font_size=9, first_col_bold=True)
callout(doc, "No overage", "There is no per-host, per-scan or per-user overage. Customers are not asked to predict estate size, buy host packs or renegotiate mid-term because the inventory grew.")
h2(doc, "7.2 What is not included")
add_table(doc, ["Item", "Commercial treatment"], [
    ("Custom development or bespoke integrations", "Quoted separately against an agreed statement of work."),
    ("White-label / OEM redistribution", "Separate OEM agreement and royalty; not included in the standard subscription."),
    ("Managed private hosting", "Optional quoted service; standard subscription is self-hosted."),
    ("On-site delivery or on-site training", "Quoted separately; remote delivery is included."),
    ("Compliance certification or audit attestation", "Advisory support only; certification is not included."),
    ("Third-party software or feed licences", "Customer responsibility where separately licensed; standard product feeds are included."),
], widths=(Cm(6.0), Cm(10.2)), font_size=9, first_col_bold=True)
h2(doc, "7.3 Commercial terms")
add_table(doc, ["Term", "Detail"], [
    ("Term", "12 months from the effective date, unless a different term is stated in the order form."),
    ("Billing", "Annual in advance or monthly in advance, as stated in the order form."),
    ("Payment terms", "Net 30 days from a valid invoice."),
    ("Currency", "USD; taxes, levies and withholding are additional."),
    ("Price protection", "List price held for the initial 12-month term; renewal increases capped at 5% unless a different written agreement applies."),
    ("Renewal", "Automatic 12-month renewal unless either party gives 30 days' written notice before the renewal date."),
    ("Termination for cause", "Either party may terminate for uncured material breach after 30 days' written notice."),
    ("Quote validity", "30 days from the issue date of this document."),
    ("Acceptance", "The subscription begins on the effective date; onboarding is scheduled within five business days of the order."),
], widths=(Cm(4.2), Cm(12.0)), font_size=9, first_col_bold=True)
h2(doc, "7.4 Illustrative economics")
body(doc, "The following comparison is illustrative only and uses a mid-market per-host range of USD 8–15 per host per month. Actual third-party pricing varies by vendor, edition, commitment and negotiated discount.")
add_table(doc, ["Estate size", "Per-host model (USD 8–15/host/month)", "Assay Unlimited"], [
    ("250 hosts", "USD 2,000 – 3,750 per month", "USD 1,100 per month"),
    ("500 hosts", "USD 4,000 – 7,500 per month", "USD 1,100 per month"),
    ("1,000 hosts", "USD 8,000 – 15,000 per month", "USD 1,100 per month"),
    ("5,000 hosts", "USD 40,000 – 75,000 per month", "USD 1,100 per month"),
], widths=(Cm(4.0), Cm(7.4), Cm(4.8)), font_size=9, first_col_bold=True)
body(doc, "At current list price, Assay is economically attractive for estates above roughly 150 hosts and increasingly compelling as the estate grows. The customer also avoids the operational cost of per-host licence reconciliation and the commercial friction of mid-term host true-ups.", size=9)

# -------------------------------------------------------------------- why Assay
h1(doc, "8. Why Assay")
h2(doc, "8.1 Differentiation")
add_table(doc, ["Dimension", "Typical per-host scanner", "Assay Unlimited"], [
    ("Licensing", "Per-host or per-asset tiers; true-ups as the estate grows.", "One subscription; unlimited hosts; no overage."),
    ("Data control", "Vendor cloud or appliance; data residency varies.", "Self-hosted; data and credentials stay in the customer environment."),
    ("Workflow", "Scan and export; remediation managed elsewhere.", "Asset, risk, lifecycle, scheduling and reporting in one place."),
    ("Evidence quality", "Tool output; analyst manually validates.", "Soft-404 baselining, content validation, confidence and triage built in."),
    ("Reporting", "Generic scan report; manual assembly for clients.", "Executive and technical HTML/CSV/PDF with asset, patch and coverage sections."),
    ("Time to value", "Procurement, deployment and training cycles.", "Remote onboarding in days; first assessment the same week."),
    ("Commercial predictability", "Host counts, modules and add-ons.", "Transparent monthly price; renewal capped."),
], widths=(Cm(3.2), Cm(6.4), Cm(6.6)), font_size=8.8, first_col_bold=True)
h2(doc, "8.2 Best-fit customers")
bullets(doc, [
    "Security teams with 150–10,000+ hosts that want predictable cost and local data control.",
    "Cybersecurity service providers delivering repeatable assessments to multiple clients.",
    "Regulated organisations that need assessment evidence, ownership and remediation status in one record.",
    "Consultancies that want consistent PTES-aligned delivery without assembling reports manually.",
])
h2(doc, "8.3 Commercial value summary")
bullets(doc, [
    "Lower licence cost at scale with no host metering.",
    "Less tool sprawl: one platform for discovery, assessment, risk, lifecycle and reporting.",
    "Faster client delivery: standardised reports and asset/topology views.",
    "Lower data-handling risk: self-hosted, encrypted credentials, read-only authenticated inventory.",
])

# --------------------------------------------------------------- onboarding
h1(doc, "9. Onboarding and support model")
h2(doc, "9.1 Included onboarding")
add_table(doc, ["Activity", "Timing", "Output"], [
    ("Kick-off and deployment review", "Day 1–2", "Architecture, network and access checklist."),
    ("Remote installation and configuration", "Day 2–3", "Running Assay instance with executor and feed configuration."),
    ("First authorised assessment", "Day 3–4", "Validated project, targets, baseline scan and report."),
    ("Operator training (two sessions)", "Day 4–5", "Scan workflow, triage, reporting and scheduling."),
    ("Acceptance review", "Day 5", "Signed onboarding checklist and support contacts."),
], widths=(Cm(6.2), Cm(4.0), Cm(6.0)), font_size=9, first_col_bold=True)
h2(doc, "9.2 Ongoing service management")
bullets(doc, [
    "Monthly service review: incidents, response times, release consumption and open risks.",
    "Quarterly roadmap and health review: coverage, feature adoption and next-quarter priorities.",
    "Annual deployment review: sizing, backup/restore validation and upgrade plan.",
    "Support portal with knowledge base, release notes and incident tracking.",
])

# ---------------------------------------------------------------- public roadmap
h1(doc, "10. Public roadmap summary")
body(doc, "The following summary is a directional plan, not a contractual commitment. Dates and scope may change based on customer feedback, security priorities and dependencies. A separate public roadmap document provides more detail.")
add_table(doc, ["Period", "Theme", "Highlights"], [
    ("Q1 2027", "Enterprise access and Windows coverage", "Native SSO/RBAC, authenticated Windows assessment, scan exclusions, audit export."),
    ("Q2 2027", "Workflow and integrations", "Ticketing/SIEM connectors, webhooks, report branding, remediation SLAs and notifications."),
    ("Q3 2027", "Cloud and compliance", "AWS/Azure inventory, container/Kubernetes posture, compliance packs, Arabic UI."),
    ("Q4 2027", "Scale and service-provider mode", "Multi-tenant workspaces, MSSP portal, 10k-host performance validation, managed-hosting option."),
], widths=(Cm(2.8), Cm(5.2), Cm(8.2)), font_size=9, first_col_bold=True)
callout(doc, "Roadmap principle", "We publish direction early and are explicit about what is available today. Roadmap items are not sold as current capabilities; customer requirements can influence prioritisation through the quarterly review.", fill=AMBER, border="D97706")

# --------------------------------------------------------------- commercial/assumptions
h1(doc, "11. Commercial terms and assumptions")
h2(doc, "11.1 Assumptions")
bullets(doc, [
    "The customer provides a supported Linux host/VM and the network path required to reach authorised targets.",
    "The customer holds the legal right to assess every target and records that authorisation in each scan.",
    "The customer operates the platform, or delegates operation to Assay under a separate services agreement.",
    "The customer is responsible for backups, TLS, SSO/VPN integration and operating-system patching.",
    "The price assumes remote delivery in English; on-site work and custom development are quoted separately.",
    "The price excludes taxes, third-party licences and any customer-specific compliance certification.",
])
h2(doc, "11.2 Proposal validity and next steps")
body(doc, "This proposal is valid for 30 days. To proceed: (1) confirm the commercial option and term; (2) sign the subscription agreement and order form; (3) schedule onboarding; (4) nominate support contacts and provide the deployment host. A technical validation session and a live demonstration can be arranged before signature.")
h2(doc, "11.3 Contact")
body(doc, "Commercial contact: [account manager] · Email: [email] · Technical contact: [solutions engineer] · Email: [email]. Replace the placeholders before issue, or request a branded version from the Assay product team.")

# --------------------------------------------------------------------- glossary
h1(doc, "12. Glossary")
add_table(doc, ["Term", "Definition"], [
    ("Asset", "A unique host, IP or URL in a project's authorised scope, enriched with OS, services and ownership."),
    ("Authorised scope", "The targets the customer has explicitly confirmed it is permitted to assess."),
    ("Confidence", "Assay' assessment of evidence strength: confirmed, likely or informational."),
    ("CVSS", "Common Vulnerability Scoring System; technical severity of a weakness."),
    ("CISA KEV", "Catalogue of vulnerabilities known to be exploited in the wild."),
    ("EPSS", "Exploit Prediction Scoring System; probability of exploitation activity in the next 30 days."),
    ("EOL", "End of life: the vendor no longer provides security updates for a release."),
    ("Finding", "A normalised observation linked to an asset, with evidence, severity and remediation."),
    ("PTES", "Penetration Testing Execution Standard; the assessment lifecycle model used by Assay."),
    ("SLA", "Service level agreement defining support response, availability and remedies."),
    ("Verified fixed", "Re-tested after remediation and no longer observed."),
    ("Untested", "A prior finding not observed in a later scan because the relevant tool or credential did not run; not treated as resolved."),
], widths=(Cm(3.2), Cm(13.0)), font_size=8.8, first_col_bold=True)

# Final note
p = doc.add_paragraph()
p.paragraph_format.space_before = Pt(24)
para_border(p, "top", BORDER, 6)
text_run(p, "Assay — capabilities, SLA and licensing · v1.0 · December 2026 · Confidential", color=MUTED, size=8)

# update fields on open
settings = doc.settings.element
update = OxmlElement("w:updateFields")
update.set(qn("w:val"), "true")
settings.append(update)

doc.save(OUT)
print("saved", OUT)
